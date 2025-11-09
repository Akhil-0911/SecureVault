
import time
from datetime import datetime, timedelta
from collections import defaultdict, deque
from typing import Dict, List, Optional, Tuple
from src.utils.logger import get_logger


class BehaviorPattern:
    def __init__(self, pattern_type: str, severity: str, description: str, 
                 evidence: Dict, threshold_exceeded: float):
        self.pattern_type = pattern_type
        self.severity = severity  # LOW, MEDIUM, HIGH, CRITICAL
        self.description = description
        self.evidence = evidence
        self.threshold_exceeded = threshold_exceeded
        self.timestamp = datetime.now()
        
    def to_dict(self):
        return {
            'pattern_type': self.pattern_type,
            'severity': self.severity,
            'description': self.description,
            'evidence': self.evidence,
            'threshold_exceeded': self.threshold_exceeded,
            'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S')
        }


class BehavioralAnalyzer:
    
    def __init__(self, config=None):
        self.logger = get_logger(__name__)
        self.config = config
        
        # Behavioral tracking
        self.file_access_history = deque(maxlen=1000)  # Last 1000 file accesses
        self.clipboard_history = deque(maxlen=500)     # Last 500 clipboard events
        self.user_sessions = defaultdict(dict)          # Per-user session data
        
        # Time windows for analysis (in seconds)
        self.rapid_access_window = 60        # 1 minute
        self.mass_operation_window = 300     # 5 minutes
        self.session_window = 3600           # 1 hour
        
        # Thresholds for anomaly detection
        self.thresholds = {
            'rapid_file_access': 20,         # 20 files in 1 minute
            'mass_file_operations': 50,      # 50 operations in 5 minutes
            'clipboard_frequency': 30,        # 30 clipboard copies in 5 minutes
            'large_file_copies': 5,          # 5 large files in short time
            'sensitive_file_access': 10,     # 10 sensitive files in session
            'unusual_hour_access': 5,        # 5 accesses during off-hours
            'consecutive_deletes': 15,       # 15 consecutive deletions
            'directory_enumeration': 25,     # 25 different directories accessed
        }
        
        # Detected anomalies
        self.detected_anomalies = deque(maxlen=100)
        self.anomaly_counts = defaultdict(int)
        
        # User baselines (learned over time)
        self.user_baselines = defaultdict(lambda: {
            'avg_files_per_hour': 0,
            'avg_clipboard_per_hour': 0,
            'typical_hours': set(),
            'typical_file_types': set(),
        })
        
        self.logger.info("Behavioral Analyzer initialized")
    
    def track_file_access(self, file_path: str, operation: str, 
                         user: str = 'system', sensitive: bool = False):
        event = {
            'timestamp': time.time(),
            'file_path': file_path,
            'operation': operation,
            'user': user,
            'sensitive': sensitive,
            'hour': datetime.now().hour
        }
        self.file_access_history.append(event)
        
        # Analyze immediately for rapid patterns
        self._analyze_file_access_patterns(user)
    
    def track_clipboard_event(self, content_size: int, patterns_detected: List[str],
                             user: str = 'system'):
        event = {
            'timestamp': time.time(),
            'content_size': content_size,
            'patterns_detected': patterns_detected,
            'user': user,
            'hour': datetime.now().hour
        }
        self.clipboard_history.append(event)
        
        # Analyze clipboard patterns
        self._analyze_clipboard_patterns(user)
    
    def _analyze_file_access_patterns(self, user: str):
        current_time = time.time()
        
        # Get recent file accesses
        recent_accesses = [
            event for event in self.file_access_history
            if current_time - event['timestamp'] < self.rapid_access_window
            and event['user'] == user
        ]
        
        # Check for rapid file access
        if len(recent_accesses) > self.thresholds['rapid_file_access']:
            self._create_anomaly(
                'rapid_file_access',
                'HIGH',
                f"User '{user}' accessed {len(recent_accesses)} files in {self.rapid_access_window}s",
                {
                    'user': user,
                    'file_count': len(recent_accesses),
                    'time_window': self.rapid_access_window,
                    'files': [e['file_path'] for e in recent_accesses[-5:]],  # Last 5 files
                },
                len(recent_accesses) / self.thresholds['rapid_file_access']
            )
        
        # Get recent operations (5-minute window)
        mass_window_accesses = [
            event for event in self.file_access_history
            if current_time - event['timestamp'] < self.mass_operation_window
            and event['user'] == user
        ]
        
        # Check for mass file operations
        if len(mass_window_accesses) > self.thresholds['mass_file_operations']:
            operation_types = defaultdict(int)
            for event in mass_window_accesses:
                operation_types[event['operation']] += 1
            
            self._create_anomaly(
                'mass_file_operations',
                'CRITICAL',
                f"User '{user}' performed {len(mass_window_accesses)} file operations in {self.mass_operation_window/60:.1f} minutes",
                {
                    'user': user,
                    'total_operations': len(mass_window_accesses),
                    'time_window': self.mass_operation_window,
                    'operation_breakdown': dict(operation_types),
                },
                len(mass_window_accesses) / self.thresholds['mass_file_operations']
            )
        
        # Check for consecutive deletions
        recent_deletes = [
            event for event in self.file_access_history
            if current_time - event['timestamp'] < 60  # Last minute
            and event['user'] == user
            and event['operation'].lower() == 'deleted'
        ]
        
        if len(recent_deletes) > self.thresholds['consecutive_deletes']:
            self._create_anomaly(
                'consecutive_deletes',
                'CRITICAL',
                f"User '{user}' deleted {len(recent_deletes)} files consecutively",
                {
                    'user': user,
                    'delete_count': len(recent_deletes),
                    'files': [e['file_path'] for e in recent_deletes[-10:]],
                },
                len(recent_deletes) / self.thresholds['consecutive_deletes']
            )
        
        # Check for sensitive file access patterns
        session_accesses = [
            event for event in self.file_access_history
            if current_time - event['timestamp'] < self.session_window
            and event['user'] == user
            and event.get('sensitive', False)
        ]
        
        if len(session_accesses) > self.thresholds['sensitive_file_access']:
            self._create_anomaly(
                'excessive_sensitive_access',
                'HIGH',
                f"User '{user}' accessed {len(session_accesses)} sensitive files in current session",
                {
                    'user': user,
                    'sensitive_count': len(session_accesses),
                    'session_duration': self.session_window / 60,
                },
                len(session_accesses) / self.thresholds['sensitive_file_access']
            )
        
        # Check for unusual hour access
        current_hour = datetime.now().hour
        if self._is_unusual_hour(current_hour):
            off_hour_accesses = [
                event for event in self.file_access_history
                if current_time - event['timestamp'] < 3600
                and event['user'] == user
                and self._is_unusual_hour(event['hour'])
            ]
            
            if len(off_hour_accesses) > self.thresholds['unusual_hour_access']:
                self._create_anomaly(
                    'unusual_hour_access',
                    'MEDIUM',
                    f"User '{user}' accessed {len(off_hour_accesses)} files during unusual hours",
                    {
                        'user': user,
                        'access_count': len(off_hour_accesses),
                        'hour': current_hour,
                    },
                    len(off_hour_accesses) / self.thresholds['unusual_hour_access']
                )
        
        # Check for directory enumeration pattern
        unique_dirs = set()
        for event in mass_window_accesses:
            import os
            dir_path = os.path.dirname(event['file_path'])
            unique_dirs.add(dir_path)
        
        if len(unique_dirs) > self.thresholds['directory_enumeration']:
            self._create_anomaly(
                'directory_enumeration',
                'HIGH',
                f"User '{user}' accessed files in {len(unique_dirs)} different directories",
                {
                    'user': user,
                    'directory_count': len(unique_dirs),
                    'directories': list(unique_dirs)[:10],  # First 10 directories
                },
                len(unique_dirs) / self.thresholds['directory_enumeration']
            )
    
    def _analyze_clipboard_patterns(self, user: str):
        current_time = time.time()
        
        # Get recent clipboard events (5-minute window)
        recent_clipboard = [
            event for event in self.clipboard_history
            if current_time - event['timestamp'] < self.mass_operation_window
            and event['user'] == user
        ]
        
        # Check for excessive clipboard usage
        if len(recent_clipboard) > self.thresholds['clipboard_frequency']:
            total_size = sum(e['content_size'] for e in recent_clipboard)
            patterns_found = set()
            for event in recent_clipboard:
                patterns_found.update(event.get('patterns_detected', []))
            
            self._create_anomaly(
                'excessive_clipboard_usage',
                'HIGH',
                f"User '{user}' copied to clipboard {len(recent_clipboard)} times in {self.mass_operation_window/60:.1f} minutes",
                {
                    'user': user,
                    'copy_count': len(recent_clipboard),
                    'total_size': total_size,
                    'patterns_detected': list(patterns_found),
                    'time_window': self.mass_operation_window,
                },
                len(recent_clipboard) / self.thresholds['clipboard_frequency']
            )
    
    def _is_unusual_hour(self, hour: int) -> bool:
        # Define business hours: 8 AM to 6 PM
        return hour < 8 or hour > 18
    
    def _create_anomaly(self, pattern_type: str, severity: str, 
                       description: str, evidence: Dict, threshold_exceeded: float):
        # Prevent duplicate alerts within short time window (60 seconds)
        recent_same_type = [
            a for a in self.detected_anomalies
            if a.pattern_type == pattern_type
            and (time.time() - a.timestamp.timestamp()) < 60
        ]
        
        if recent_same_type:
            return  # Don't create duplicate alert
        
        anomaly = BehaviorPattern(
            pattern_type=pattern_type,
            severity=severity,
            description=description,
            evidence=evidence,
            threshold_exceeded=threshold_exceeded
        )
        
        self.detected_anomalies.append(anomaly)
        self.anomaly_counts[pattern_type] += 1
        
        self.logger.warning(
            f"BEHAVIORAL ANOMALY DETECTED: [{severity}] {description}"
        )
        
        # Print to console for visibility
        print(f"\n⚠️  BEHAVIORAL ALERT [{severity}]")
        print(f"   Type: {pattern_type}")
        print(f"   {description}")
        print(f"   Threshold exceeded by: {threshold_exceeded:.1f}x")
    
    def get_recent_anomalies(self, limit: int = 50) -> List[Dict]:
        anomalies = list(self.detected_anomalies)[-limit:]
        return [a.to_dict() for a in anomalies]
    
    def get_user_risk_score(self, user: str = 'system') -> Tuple[int, str]:
        current_time = time.time()
        
        # Count recent anomalies for this user (last hour)
        recent_anomalies = [
            a for a in self.detected_anomalies
            if (current_time - a.timestamp.timestamp()) < 3600
            and a.evidence.get('user') == user
        ]
        
        if not recent_anomalies:
            return 0, 'LOW'
        
        # Calculate score based on severity and frequency
        score = 0
        severity_weights = {
            'LOW': 10,
            'MEDIUM': 25,
            'HIGH': 40,
            'CRITICAL': 60
        }
        
        for anomaly in recent_anomalies:
            base_score = severity_weights.get(anomaly.severity, 10)
            # Multiply by threshold exceeded
            score += base_score * min(anomaly.threshold_exceeded, 3)
        
        # Cap at 100
        score = min(int(score), 100)
        
        # Determine risk level
        if score >= 80:
            risk_level = 'CRITICAL'
        elif score >= 60:
            risk_level = 'HIGH'
        elif score >= 40:
            risk_level = 'MEDIUM'
        else:
            risk_level = 'LOW'
        
        return score, risk_level
    
    def get_anomaly_summary(self) -> Dict:
        current_time = time.time()
        
        # Recent anomalies (last hour)
        recent = [
            a for a in self.detected_anomalies
            if (current_time - a.timestamp.timestamp()) < 3600
        ]
        
        # Count by severity
        severity_counts = defaultdict(int)
        for anomaly in recent:
            severity_counts[anomaly.severity] += 1
        
        # Count by type
        type_counts = defaultdict(int)
        for anomaly in recent:
            type_counts[anomaly.pattern_type] += 1
        
        return {
            'total_anomalies_detected': len(self.detected_anomalies),
            'recent_anomalies_1h': len(recent),
            'severity_breakdown': dict(severity_counts),
            'type_breakdown': dict(type_counts),
            'total_by_type': dict(self.anomaly_counts),
        }
    
    def set_threshold(self, threshold_name: str, value: int):
        if threshold_name in self.thresholds:
            old_value = self.thresholds[threshold_name]
            self.thresholds[threshold_name] = value
            self.logger.info(
                f"Threshold '{threshold_name}' updated: {old_value} -> {value}"
            )
        else:
            self.logger.warning(f"Unknown threshold: {threshold_name}")
    
    def get_thresholds(self) -> Dict[str, int]:
        return dict(self.thresholds)
    
    def clear_history(self):
        self.file_access_history.clear()
        self.clipboard_history.clear()
        self.detected_anomalies.clear()
        self.logger.info("Behavioral analysis history cleared")
