"""
Upload Monitoring Component for SecureVault
Detects suspicious uploads to the internet via browsers and file transfer clients

Features:
- Browser upload detection (Chrome, Firefox, Edge)
- FTP/SFTP upload monitoring
- Cloud service upload detection (Dropbox, Google Drive, OneDrive)
- Network traffic analysis
- Pattern-based sensitive data detection
- Role-based policy enforcement (BLOCK, ALERT, LOG)
"""

import os
import time
import threading
import psutil
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from pathlib import Path
from dataclasses import dataclass

from src.utils.logger import get_logger
from src.pattern_matcher import PatternMatcher
from src.security_policy.policy_engine import PolicyEngine, PolicyAction


@dataclass
class UploadAttempt:
    """Record of a file upload attempt"""
    timestamp: datetime
    file_path: str
    file_size: int
    destination: str  # URL, cloud service, or FTP server
    application: str  # Browser or client name
    status: str  # 'ALLOWED', 'BLOCKED', 'QUARANTINED'
    user: str
    sensitive_data_found: bool = False
    patterns_detected: List[str] = None
    policy_applied: str = ""
    reason: str = ""
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for logging"""
        return {
            'timestamp': self.timestamp.isoformat(),
            'file_path': self.file_path,
            'file_size': self.file_size,
            'destination': self.destination,
            'application': self.application,
            'status': self.status,
            'user': self.user,
            'sensitive_data_found': self.sensitive_data_found,
            'patterns_detected': self.patterns_detected or [],
            'policy_applied': self.policy_applied,
            'reason': self.reason
        }


class UploadMonitor:
    """
    Network upload monitoring system
    
    Features:
    - Browser upload detection
    - FTP/SFTP/SCP monitoring
    - Cloud service upload detection
    - Sensitive data scanning
    - Policy-based blocking
    """
    
    def __init__(self, config, policy_engine=None):
        self.config = config
        self.policy_engine = policy_engine
        self.logger = get_logger(__name__)
        
        # Initialize pattern matcher for sensitive data detection with built-in patterns
        sensitive_patterns = getattr(config, 'sensitive_patterns', None)
        self.pattern_matcher = PatternMatcher(
            patterns=sensitive_patterns,
            use_builtin=True
        ) if sensitive_patterns else PatternMatcher(use_builtin=True)
        
        # Monitoring state
        self.running = False
        self.thread = None
        
        # Upload tracking
        self.upload_history: List[UploadAttempt] = []
        self.blocked_uploads: List[UploadAttempt] = []
        
        # Monitored applications
        self.browser_processes = [
            'chrome.exe', 'firefox.exe', 'msedge.exe', 'opera.exe',
            'brave.exe', 'safari.exe', 'iexplore.exe'
        ]
        
        self.ftp_clients = [
            'filezilla.exe', 'winscp.exe', 'cyberduck.exe',
            'coreftp.exe', 'flashfxp.exe', 'smartftp.exe'
        ]
        
        self.cloud_clients = [
            'dropbox.exe', 'googledrivesync.exe', 'onedrive.exe',
            'box.exe', 'mega.exe', 'sync.exe', 'pcloud.exe'
        ]
        
        # Whitelisted destinations
        self.whitelisted_domains = set()
        self.blacklisted_domains = set()
        
        # Quarantine directory
        self.quarantine_dir = Path("quarantine/uploads")
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        
        # Statistics
        self.stats = {
            'uploads_detected': 0,
            'uploads_blocked': 0,
            'sensitive_uploads_detected': 0,
            'files_quarantined': 0,
            'browser_uploads': 0,
            'ftp_uploads': 0,
            'cloud_uploads': 0
        }
        
        self.logger.info("Upload monitor initialized")
    
    def start(self):
        """Start upload monitoring"""
        if self.running:
            return
        
        self.running = True
        self.thread = threading.Thread(target=self._monitor_loop)
        self.thread.daemon = True
        self.thread.start()
        self.logger.info("Upload monitoring started")
    
    def stop(self):
        """Stop upload monitoring"""
        self.running = False
        if self.thread:
            self.thread.join()
        self.logger.info("Upload monitoring stopped")
    
    def _monitor_loop(self):
        """Main monitoring loop"""
        try:
            while self.running:
                try:
                    # Monitor running processes for upload activity
                    self._check_upload_processes()
                    
                    # Check network connections
                    self._check_network_connections()
                    
                    time.sleep(5)  # Check every 5 seconds
                    
                except Exception as e:
                    self.logger.error(f"Error in upload monitoring loop: {str(e)}")
                    time.sleep(10)
        
        except Exception as e:
            self.logger.error(f"Fatal error in upload monitoring: {str(e)}")
            self.running = False
    
    def _check_upload_processes(self):
        """Check for running upload-capable processes"""
        try:
            for proc in psutil.process_iter(['name', 'cmdline']):
                proc_name = proc.info['name'].lower() if proc.info['name'] else ''
                
                # Check if it's a monitored process
                if any(browser in proc_name for browser in self.browser_processes):
                    # Browser detected - could be uploading
                    pass  # We'll detect actual uploads through network monitoring
                
                elif any(ftp in proc_name for ftp in self.ftp_clients):
                    self.logger.info(f"FTP client detected: {proc_name}")
                
                elif any(cloud in proc_name for cloud in self.cloud_clients):
                    self.logger.info(f"Cloud sync client detected: {proc_name}")
        
        except Exception as e:
            self.logger.debug(f"Error checking upload processes: {str(e)}")
    
    def _check_network_connections(self):
        """Monitor network connections for upload activity"""
        try:
            # Get all network connections
            connections = psutil.net_connections(kind='inet')
            
            for conn in connections:
                if conn.status == psutil.CONN_ESTABLISHED:
                    # Check if connection is outbound (uploading)
                    if conn.laddr and conn.raddr:
                        # Remote address exists - potential upload
                        remote_ip = conn.raddr.ip
                        remote_port = conn.raddr.port
                        
                        # Check common upload ports
                        upload_ports = [
                            80, 443,  # HTTP/HTTPS
                            21, 22,   # FTP/SFTP
                            990,      # FTPS
                            3000, 8000, 8080  # Common web servers
                        ]
                        
                        if remote_port in upload_ports:
                            # Potential upload connection
                            self.logger.debug(f"Upload connection detected: {remote_ip}:{remote_port}")
        
        except Exception as e:
            self.logger.debug(f"Error checking network connections: {str(e)}")
    
    def check_upload(self, file_path: str, destination: str, 
                    application: str = "Unknown") -> Tuple[bool, str]:
        """
        Check if a file upload should be allowed
        
        Args:
            file_path: Path to file being uploaded
            destination: Upload destination (URL, server, etc.)
            application: Application performing the upload
        
        Returns:
            (allowed, reason) tuple
        """
        try:
            self.stats['uploads_detected'] += 1
            
            # Determine upload type
            if any(browser in application.lower() for browser in ['chrome', 'firefox', 'edge', 'safari']):
                self.stats['browser_uploads'] += 1
            elif any(ftp in application.lower() for ftp in ['ftp', 'filezilla', 'winscp']):
                self.stats['ftp_uploads'] += 1
            elif any(cloud in application.lower() for cloud in ['dropbox', 'drive', 'onedrive']):
                self.stats['cloud_uploads'] += 1
            
            # Check if destination is whitelisted
            if self._is_whitelisted_destination(destination):
                return True, "Destination is whitelisted"
            
            # Check if destination is blacklisted
            if self._is_blacklisted_destination(destination):
                self._log_blocked_upload(file_path, destination, application, 
                                        "Destination is blacklisted")
                return False, "Destination is blacklisted"
            
            # Check if file exists
            if not os.path.exists(file_path):
                return True, "File not found for scanning"
            
            # Get file size
            try:
                file_size = os.path.getsize(file_path)
            except:
                file_size = 0
            
            # Check file size limit
            max_upload_size = getattr(self.config, 'max_upload_size', 100 * 1024 * 1024)  # 100MB default
            if file_size > max_upload_size:
                self._log_blocked_upload(file_path, destination, application,
                                        f"File size ({file_size} bytes) exceeds limit")
                return False, f"File size exceeds {max_upload_size} bytes limit"
            
            # Scan file for sensitive data
            is_sensitive, patterns = self._check_file_for_sensitive_data(file_path)
            
            if is_sensitive:
                self.stats['sensitive_uploads_detected'] += 1
                
                # Apply policy
                action = self._get_policy_action(file_path, destination, patterns)
                
                if action == "BLOCK":
                    self._log_blocked_upload(file_path, destination, application,
                                            f"Sensitive data detected: {patterns}",
                                            patterns)
                    
                    # Optionally quarantine
                    if getattr(self.config, 'quarantine_blocked_uploads', False):
                        self._quarantine_file(file_path)
                    
                    return False, f"Upload blocked - sensitive data detected: {', '.join(patterns[:3])}"
                
                elif action == "ALERT":
                    self._log_alert(file_path, destination, application, patterns)
                    # Allow but log
                    self._log_allowed_upload(file_path, destination, application,
                                            f"Sensitive data detected (ALERT mode): {patterns}",
                                            patterns)
                    return True, "Upload allowed with alert"
                
                else:  # LOG
                    self._log_allowed_upload(file_path, destination, application,
                                            f"Sensitive data detected (LOG mode): {patterns}",
                                            patterns)
                    return True, "Upload allowed (logged)"
            
            # No sensitive data - allow
            self._log_allowed_upload(file_path, destination, application,
                                    "No sensitive data detected")
            return True, "Upload allowed"
        
        except Exception as e:
            self.logger.error(f"Error checking upload: {str(e)}")
            return False, f"Error: {str(e)}"
    
    def _check_file_for_sensitive_data(self, file_path: str) -> Tuple[bool, List[str]]:
        """
        Check if file contains sensitive data
        Returns: (is_sensitive, patterns_found)
        """
        try:
            if not self.pattern_matcher:
                return False, []
            
            # Scan file
            try:
                result = self.pattern_matcher.scan_file(file_path)
                if result:
                    patterns = list(result.keys())
                    return True, patterns
                return False, []
            
            except:
                # If can't scan file content, check filename
                file_name = os.path.basename(file_path).lower()
                sensitive_keywords = [
                    'password', 'confidential', 'secret', 'private',
                    'ssn', 'credit', 'financial', 'salary', 'proprietary',
                    'internal', 'restricted'
                ]
                
                for keyword in sensitive_keywords:
                    if keyword in file_name:
                        return True, [f'filename_{keyword}']
                
                return False, []
        
        except Exception as e:
            self.logger.debug(f"Error checking file for sensitive data: {str(e)}")
            return False, []
    
    def _get_policy_action(self, file_path: str, destination: str, 
                          patterns: List[str]) -> str:
        """
        Determine policy action based on file and context
        Returns: "BLOCK", "ALERT", or "LOG"
        """
        try:
            # Check policy engine if available
            if self.policy_engine:
                context = {
                    'file_path': file_path,
                    'destination': destination,
                    'patterns': patterns,
                    'user': os.getenv('USERNAME', 'Unknown')
                }
                
                actions = self.policy_engine.evaluate_policy('upload', context)
                
                if PolicyAction.BLOCK in actions:
                    return "BLOCK"
                elif PolicyAction.ALERT in actions:
                    return "ALERT"
                else:
                    return "LOG"
            
            # Default policy from config
            default_action = getattr(self.config, 'upload_policy_action', 'BLOCK')
            return default_action
        
        except Exception as e:
            self.logger.error(f"Error determining policy action: {str(e)}")
            return "BLOCK"  # Fail-safe to BLOCK
    
    def _is_whitelisted_destination(self, destination: str) -> bool:
        """Check if destination is whitelisted"""
        if not self.whitelisted_domains:
            return False
        
        return any(domain in destination for domain in self.whitelisted_domains)
    
    def _is_blacklisted_destination(self, destination: str) -> bool:
        """Check if destination is blacklisted"""
        if not self.blacklisted_domains:
            return False
        
        return any(domain in destination for domain in self.blacklisted_domains)
    
    def _log_blocked_upload(self, file_path: str, destination: str, application: str,
                           reason: str, patterns: List[str] = None):
        """Log blocked upload attempt"""
        try:
            upload = UploadAttempt(
                timestamp=datetime.now(),
                file_path=file_path,
                file_size=os.path.getsize(file_path) if os.path.exists(file_path) else 0,
                destination=destination,
                application=application,
                status='BLOCKED',
                user=os.getenv('USERNAME', 'Unknown'),
                sensitive_data_found=bool(patterns),
                patterns_detected=patterns or [],
                policy_applied='BLOCK',
                reason=reason
            )
            
            self.blocked_uploads.append(upload)
            self.stats['uploads_blocked'] += 1
            
            self.logger.warning(f"Upload blocked: {file_path} -> {destination} ({reason})")
        
        except Exception as e:
            self.logger.error(f"Error logging blocked upload: {str(e)}")
    
    def _log_allowed_upload(self, file_path: str, destination: str, application: str,
                           reason: str, patterns: List[str] = None):
        """Log allowed upload"""
        try:
            upload = UploadAttempt(
                timestamp=datetime.now(),
                file_path=file_path,
                file_size=os.path.getsize(file_path) if os.path.exists(file_path) else 0,
                destination=destination,
                application=application,
                status='ALLOWED',
                user=os.getenv('USERNAME', 'Unknown'),
                sensitive_data_found=bool(patterns),
                patterns_detected=patterns or [],
                policy_applied='ALLOW',
                reason=reason
            )
            
            self.upload_history.append(upload)
            self.logger.info(f"Upload allowed: {file_path} -> {destination}")
        
        except Exception as e:
            self.logger.error(f"Error logging allowed upload: {str(e)}")
    
    def _log_alert(self, file_path: str, destination: str, application: str,
                  patterns: List[str]):
        """Log upload alert"""
        try:
            self.logger.warning(
                f"ALERT: Sensitive data upload detected\n"
                f"  File: {file_path}\n"
                f"  Destination: {destination}\n"
                f"  Application: {application}\n"
                f"  Patterns: {', '.join(patterns)}"
            )
            
            print(f"\n⚠️  UPLOAD ALERT!")
            print(f"   File: {os.path.basename(file_path)}")
            print(f"   Destination: {destination}")
            print(f"   Sensitive patterns detected: {', '.join(patterns[:5])}")
            print(f"   Application: {application}\n")
        
        except Exception as e:
            self.logger.error(f"Error logging alert: {str(e)}")
    
    def _quarantine_file(self, file_path: str):
        """Quarantine a file to prevent upload"""
        try:
            import shutil
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            file_name = os.path.basename(file_path)
            quarantine_path = self.quarantine_dir / f"{timestamp}_{file_name}"
            
            shutil.copy2(file_path, quarantine_path)
            self.stats['files_quarantined'] += 1
            
            self.logger.info(f"File quarantined: {file_path} -> {quarantine_path}")
        
        except Exception as e:
            self.logger.error(f"Error quarantining file: {str(e)}")
    
    # ==================== Management Methods ====================
    
    def add_whitelisted_domain(self, domain: str):
        """Add domain to whitelist"""
        self.whitelisted_domains.add(domain)
        self.logger.info(f"Domain added to whitelist: {domain}")
    
    def add_blacklisted_domain(self, domain: str):
        """Add domain to blacklist"""
        self.blacklisted_domains.add(domain)
        self.logger.info(f"Domain added to blacklist: {domain}")
    
    def remove_whitelisted_domain(self, domain: str):
        """Remove domain from whitelist"""
        if domain in self.whitelisted_domains:
            self.whitelisted_domains.remove(domain)
            self.logger.info(f"Domain removed from whitelist: {domain}")
    
    def remove_blacklisted_domain(self, domain: str):
        """Remove domain from blacklist"""
        if domain in self.blacklisted_domains:
            self.blacklisted_domains.remove(domain)
            self.logger.info(f"Domain removed from blacklist: {domain}")
    
    def get_upload_history(self) -> List[Dict]:
        """Get upload history"""
        return [u.to_dict() for u in self.upload_history]
    
    def get_blocked_uploads(self) -> List[Dict]:
        """Get blocked uploads"""
        return [u.to_dict() for u in self.blocked_uploads]
    
    def get_statistics(self) -> Dict:
        """Get upload monitoring statistics"""
        return {
            **self.stats,
            'total_uploads': len(self.upload_history),
            'total_blocked': len(self.blocked_uploads),
            'whitelisted_domains': len(self.whitelisted_domains),
            'blacklisted_domains': len(self.blacklisted_domains)
        }
    
    def get_recent_uploads(self, count: int = 10) -> List[Dict]:
        """Get recent upload attempts"""
        all_uploads = sorted(
            self.upload_history + self.blocked_uploads,
            key=lambda x: x.timestamp,
            reverse=True
        )
        return [u.to_dict() for u in all_uploads[:count]]
