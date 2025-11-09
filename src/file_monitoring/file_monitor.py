"""
File system monitoring component for SecureVault
"""

import time
import threading
import os
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from src.utils.logger import get_logger
from src.file_monitoring.classifier import FileClassifier
from src.pattern_matcher import PatternMatcher
from src.file_monitoring.hybrid_detector import HybridPIIDetector
from src.behavioral_analysis.behavioral_analyzer import BehavioralAnalyzer

class FileEventHandler(FileSystemEventHandler):
    def __init__(self, config, classifier, pattern_matcher, behavioral_analyzer=None):
        self.config = config
        self.classifier = classifier
        self.pattern_matcher = pattern_matcher
        self.behavioral_analyzer = behavioral_analyzer
        self.logger = get_logger(__name__)
        self.logger.info("FileEventHandler initialized")
        self.file_monitor = None
        self.recent_moves = {}  # Track recent move operations: {dest_path: (timestamp, src_path)}
        self.recent_deletes = {}  # Track recent deletes from moves: {src_path: timestamp}
        self.recent_creates = {}  # Track recent creates to ignore immediate modifications: {file_path: timestamp}
        self.recent_modifies = {}  # Track recent modifies to prevent duplicates: {file_path: timestamp}

    def set_file_monitor(self, file_monitor):
        self.file_monitor = file_monitor

    def on_created(self, event):
        if not event.is_directory:
            current_time = time.time()
            
            # Check if this is actually a moved file (watchdog sometimes fires both moved and created)
            if event.src_path in self.recent_moves:
                move_time, src = self.recent_moves[event.src_path]
                if current_time - move_time < 2:
                    self.logger.info(f"Skipping duplicate create event for moved file: {event.src_path}")
                    return
            
            # Track this creation to ignore immediate modifications
            self.recent_creates[event.src_path] = current_time
            
            # Clean old entries (older than 3 seconds)
            self.recent_creates = {k: v for k, v in self.recent_creates.items() if current_time - v < 3}
            
            self.logger.info(f"File created: {event.src_path}")
            self._process_file(event.src_path, "created")

    def on_modified(self, event):
        if not event.is_directory:
            current_time = time.time()
            
            # Ignore modifications that happen immediately after creation (within 2 seconds)
            if event.src_path in self.recent_creates:
                create_time = self.recent_creates[event.src_path]
                if current_time - create_time < 2:
                    self.logger.info(f"Skipping modify event immediately after creation: {event.src_path}")
                    return
            
            # Check for duplicate modify events (within 2 seconds to handle editor autosaves)
            if event.src_path in self.recent_modifies:
                last_modify_time = self.recent_modifies[event.src_path]
                if current_time - last_modify_time < 2.0:
                    self.logger.info(f"Skipping duplicate modify event: {event.src_path}")
                    return
            
            # Track this modification
            self.recent_modifies[event.src_path] = current_time
            
            # Clean old entries (older than 5 seconds)
            self.recent_modifies = {k: v for k, v in self.recent_modifies.items() if current_time - v < 5}
            
            self.logger.info(f"File modified: {event.src_path}")
            self._process_file(event.src_path, "modified")

    def on_moved(self, event):
        if not event.is_directory:
            current_time = time.time()
            
            # Track this move to prevent duplicate create/delete events
            self.recent_moves[event.dest_path] = (current_time, event.src_path)
            self.recent_deletes[event.src_path] = current_time
            
            # Clean old entries (older than 2 seconds)
            self.recent_moves = {k: v for k, v in self.recent_moves.items() if current_time - v[0] < 2}
            self.recent_deletes = {k: v for k, v in self.recent_deletes.items() if current_time - v < 2}
            
            # Determine if it's a rename or move
            src_dir = os.path.dirname(os.path.abspath(event.src_path))
            dest_dir = os.path.dirname(os.path.abspath(event.dest_path))
            
            if src_dir == dest_dir:
                # Same directory = rename
                event_type = "renamed"
                self.logger.info(f"File RENAMED: {os.path.basename(event.src_path)} -> {os.path.basename(event.dest_path)}")
            else:
                # Different directory = move
                event_type = "moved"
                self.logger.info(f"File MOVED: {event.src_path} -> {event.dest_path}")
            
            self._process_file(event.dest_path, event_type, src_path=event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            # Check if this delete is part of a move operation
            current_time = time.time()
            if event.src_path in self.recent_deletes:
                delete_time = self.recent_deletes[event.src_path]
                if current_time - delete_time < 2:
                    self.logger.info(f"Skipping delete event for moved file: {event.src_path}")
                    return
            
            self.logger.info(f"File deleted: {event.src_path}")
            self._process_file(event.src_path, "deleted")

    def _process_file(self, file_path, event_type, src_path=None):
        try:
            self.logger.info(f"Processing file: {file_path} ({event_type})")
            
            # Convert paths to absolute paths for comparison
            file_path = os.path.abspath(file_path)
            monitored_dirs = [os.path.abspath(d) for d in self.config.monitored_directories]
            
            # Check if file is in monitored directory
            is_monitored = any(file_path.startswith(d) for d in monitored_dirs)
            self.logger.info(f"File is in monitored directory: {is_monitored}")
            self.logger.info(f"File path: {file_path}")
            self.logger.info(f"Monitored directories: {monitored_dirs}")
            
            if not is_monitored:
                return

            # For deleted files, we can't scan them, so just log the deletion
            if event_type == "deleted":
                self.logger.warning(f"File deleted: {file_path}")
                if hasattr(self, 'file_monitor') and self.file_monitor:
                    self.file_monitor.log_activity(file_path, event_type, False, None)
                return

            # Classify file (for non-deleted files)
            file_type = self.classifier.classify_file(file_path)
            self.logger.info(f"File type: {file_type}")
            
            # Check for sensitive patterns
            sensitive_data = self.pattern_matcher.scan_file(file_path)
            sensitive_data_detected = bool(sensitive_data)
            self.logger.info(f"Sensitive data detected: {sensitive_data_detected}")
            
            # Track behavioral patterns
            if self.behavioral_analyzer:
                self.behavioral_analyzer.track_file_access(
                    file_path=file_path,
                    operation=event_type,
                    user='system',  # Can be enhanced with actual user detection
                    sensitive=sensitive_data_detected
                )
            
            # Log the activity
            if hasattr(self, 'file_monitor') and self.file_monitor:
                # For rename/move operations, include the source path
                extra_info = None
                if event_type in ["renamed", "moved"] and src_path:
                    extra_info = {'src_path': src_path}
                self.file_monitor.log_activity(file_path, event_type, sensitive_data_detected, sensitive_data, extra_info)
                print(f"[DEBUG] Activity logged: {os.path.basename(file_path)} - {event_type}")
            else:
                print(f"[ERROR] file_monitor not available - activity NOT logged!")
            
            if sensitive_data_detected:
                self.logger.warning(
                    f"Sensitive data detected in {file_path} ({event_type}): {sensitive_data}"
                )
            else:
                self.logger.info(f"No sensitive data in {file_path} ({event_type})")
                # TODO: Implement quarantine and alert mechanisms
                
        except Exception as e:
            self.logger.error(f"Error processing file {file_path}: {str(e)}")

class FileMonitor:
    def __init__(self, config, custom_keywords=None, enable_behavioral_analysis=True, enable_ml=True):
        """
        Initialize file monitor
        
        Args:
            config: Configuration object
            custom_keywords: List of custom keywords/project names to detect
            enable_behavioral_analysis: Enable behavioral anomaly detection
            enable_ml: Enable ML-based PII detection (hybrid mode)
        """
        self.config = config
        self.logger = get_logger(__name__)
        self.observer = Observer()
        self.classifier = FileClassifier()
        
        # Initialize hybrid detector (ML + Regex) with custom keywords
        self.pattern_matcher = HybridPIIDetector(
            config=config,
            custom_keywords=custom_keywords or [],
            enable_ml=enable_ml
        )
        
        # Log detection mode
        stats = self.pattern_matcher.get_detection_stats()
        self.logger.info(f"File monitoring mode: {stats['detection_mode']}")
        if stats.get('ml_enabled'):
            self.logger.info("✓ ML-enhanced PII detection active")
        else:
            self.logger.info("→ Using regex-based detection only")
        
        # Initialize behavioral analyzer
        self.behavioral_analyzer = None
        if enable_behavioral_analysis:
            self.behavioral_analyzer = BehavioralAnalyzer(config)
            self.logger.info("Behavioral analysis enabled")
        
        self.handler = FileEventHandler(config, self.classifier, self.pattern_matcher, self.behavioral_analyzer)
        self.running = False
        self.thread = None
        self.logger.info("FileMonitor initialized")
        self.activity_log = []  # Store recent file activities
        self.handler.set_file_monitor(self)  # Wire up the handler to this monitor

    def log_activity(self, file_path, event_type, sensitive_data_detected, sensitive_data=None, extra_info=None):
        from datetime import datetime
        activity = {
            'file_name': file_path,
            'change_type': event_type,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'sensitive_data_detected': sensitive_data_detected,
            'sensitive_data': sensitive_data
        }
        # Add extra info if provided (e.g., src_path for rename/move)
        if extra_info:
            activity.update(extra_info)
        
        self.activity_log.append(activity)
        print(f"[DEBUG] Activity added to log. Total: {len(self.activity_log)}")
        
        # Keep only the last 100 activities
        if len(self.activity_log) > 100:
            self.activity_log = self.activity_log[-100:]

    def get_recent_activities(self):
        return list(self.activity_log)
    
    def add_custom_keyword(self, keyword: str):
        """Add a custom keyword to monitor (e.g., internal project name)"""
        self.pattern_matcher.add_custom_keyword(keyword)
        self.logger.info(f"Added custom keyword to file monitoring: {keyword}")
    
    def add_custom_pattern(self, label: str, pattern: str):
        """Add a custom regex pattern to monitor"""
        self.pattern_matcher.add_custom_pattern(label, pattern)
        self.logger.info(f"Added custom pattern to file monitoring: {label}")
    
    def get_active_patterns(self):
        """Get list of all active pattern labels"""
        return self.pattern_matcher.get_pattern_labels()
    
    def get_behavioral_anomalies(self, limit=50):
        """Get recent behavioral anomalies"""
        if self.behavioral_analyzer:
            return self.behavioral_analyzer.get_recent_anomalies(limit)
        return []
    
    def get_user_risk_score(self, user='system'):
        """Get risk score for a user"""
        if self.behavioral_analyzer:
            return self.behavioral_analyzer.get_user_risk_score(user)
        return 0, 'LOW'
    
    def get_anomaly_summary(self):
        """Get summary of behavioral anomalies"""
        if self.behavioral_analyzer:
            return self.behavioral_analyzer.get_anomaly_summary()
        return {}
    
    def set_behavioral_threshold(self, threshold_name, value):
        """Update a behavioral detection threshold"""
        if self.behavioral_analyzer:
            self.behavioral_analyzer.set_threshold(threshold_name, value)
    
    def get_behavioral_thresholds(self):
        """Get current behavioral thresholds"""
        if self.behavioral_analyzer:
            return self.behavioral_analyzer.get_thresholds()
        return {}

    def start(self):
        """Start the file monitoring system"""
        if self.running:
            return

        self.running = True
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True
        self.thread.start()
        self.logger.info("File monitor thread started")

    def stop(self):
        """Stop the file monitoring system"""
        self.running = False
        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join()
        if self.thread:
            self.thread.join()
        self.logger.info("File monitor stopped")

    def _run(self):
        """Run the file monitoring system"""
        try:
            # Schedule observers for each monitored directory
            for directory in self.config.monitored_directories:
                path = Path(directory)
                if path.exists():
                    self.observer.schedule(self.handler, str(path), recursive=True)
                    self.logger.info(f"Monitoring directory: {directory}")
                else:
                    self.logger.warning(f"Directory does not exist: {directory}")

            # Start the observer
            self.observer.start()
            self.logger.info("File monitoring system started")

            # Keep the thread alive
            while self.running:
                time.sleep(1)

        except Exception as e:
            self.logger.error(f"Error in file monitoring system: {str(e)}")
            self.running = False 