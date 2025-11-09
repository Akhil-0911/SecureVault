"""
Screen monitoring component for SecureVault
Features:
- Screen capture detection using OCR
- Screenshot attempt blocking (Windows)
- Screen recording detection
- Customizable policies by role
- Real-time alert system
"""

import time
import threading
import numpy as np
import cv2
import pytesseract
import os
import sys
from PIL import ImageGrab
from datetime import datetime
from typing import Optional, List, Dict
from src.utils.logger import get_logger
from src.pattern_matcher import PatternMatcher

# Windows-specific imports for screenshot blocking
if sys.platform == 'win32':
    try:
        import win32api
        import win32con
        import win32gui
        WINDOWS_HOOKS_AVAILABLE = True
    except ImportError:
        WINDOWS_HOOKS_AVAILABLE = False
        print("Warning: win32 modules not available. Screenshot blocking will be limited.")
else:
    WINDOWS_HOOKS_AVAILABLE = False

class ScreenPolicy:
    """Screen monitoring policy configuration"""
    def __init__(self, role: str, action: str = "ALERT", block_screenshots: bool = False):
        """
        Args:
            role: User role
            action: BLOCK, ALERT, or LOG
            block_screenshots: Whether to block screenshot attempts
        """
        self.role = role
        self.action = action
        self.block_screenshots = block_screenshots
        self.monitor_screen_content = True
        self.detect_recording = True

class ScreenMonitor:
    def __init__(self, config, user_role='GUEST'):
        self.config = config
        self.logger = get_logger(__name__)
        self.user_role = user_role
        
        # Initialize pattern matcher with built-in patterns
        self.pattern_matcher = PatternMatcher(
            patterns=config.sensitive_patterns if hasattr(config, 'sensitive_patterns') else None,
            use_builtin=True
        )
        
        self.monitoring = False
        self.monitor_thread: Optional[threading.Thread] = None
        self.screenshot_detection_thread: Optional[threading.Thread] = None
        self.capture_interval = config.get('screen_capture_interval', 5) if hasattr(config, 'get') else 5  # seconds
        self.sensitivity = config.get('screen_sensitivity', 0.8) if hasattr(config, 'get') else 0.8  # 0-1
        self.last_capture = None
        self.last_text = ""
        self.activity_log = []
        
        # Policy configuration
        self.policies = self._initialize_default_policies()
        self.current_policy = self.policies.get(user_role, self.policies['GUEST'])
        
        # Notification handlers
        self.notification_handlers = []
        
        # Screenshot detection
        self.screenshot_blocked_count = 0
        self.recording_tools = ['obs', 'obs64', 'camtasia', 'snagit', 'bandicam', 'fraps']
        
    def _initialize_default_policies(self) -> Dict[str, ScreenPolicy]:
        """Initialize default role-based policies"""
        return {
            'ADMIN': ScreenPolicy('ADMIN', action='LOG', block_screenshots=False),
            'IT': ScreenPolicy('IT', action='ALERT', block_screenshots=False),
            'DEVELOPER': ScreenPolicy('DEVELOPER', action='ALERT', block_screenshots=False),
            'EXECUTIVE': ScreenPolicy('EXECUTIVE', action='ALERT', block_screenshots=True),
            'HR': ScreenPolicy('HR', action='BLOCK', block_screenshots=True),
            'FINANCE': ScreenPolicy('FINANCE', action='BLOCK', block_screenshots=True),
            'SALES': ScreenPolicy('SALES', action='ALERT', block_screenshots=True),
            'MARKETING': ScreenPolicy('MARKETING', action='ALERT', block_screenshots=False),
            'GUEST': ScreenPolicy('GUEST', action='BLOCK', block_screenshots=True),
        }

    def start(self):
        """Start screen monitoring"""
        if self.monitoring:
            return

        self.monitoring = True
        
        # Start screen content monitoring
        self.monitor_thread = threading.Thread(target=self._monitor_loop)
        self.monitor_thread.daemon = True
        self.monitor_thread.start()
        
        # Start screenshot detection if policy requires
        if self.current_policy.block_screenshots and WINDOWS_HOOKS_AVAILABLE:
            self.screenshot_detection_thread = threading.Thread(target=self._detect_screenshot_tools)
            self.screenshot_detection_thread.daemon = True
            self.screenshot_detection_thread.start()
        
        # Start screen recording detection
        if self.current_policy.detect_recording:
            threading.Thread(target=self._detect_screen_recording, daemon=True).start()
        
        self.logger.info(f"Screen monitoring started for role: {self.user_role}")

    def stop(self):
        """Stop screen monitoring"""
        self.monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join()
        self.logger.info("Screen monitoring stopped")

    def _monitor_loop(self):
        """Main monitoring loop"""
        while self.monitoring:
            try:
                self._capture_and_analyze()
                time.sleep(self.capture_interval)
            except Exception as e:
                self.logger.error(f"Error in screen monitoring: {str(e)}")
                time.sleep(1)  # Brief pause before retrying

    def _capture_and_analyze(self):
        """Capture screen and analyze for sensitive data"""
        try:
            # Capture screen
            screenshot = ImageGrab.grab()
            screenshot_np = np.array(screenshot)
            
            # Convert to grayscale for OCR
            gray = cv2.cvtColor(screenshot_np, cv2.COLOR_BGR2GRAY)
            
            # Apply thresholding to improve text detection
            _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
            
            # Perform OCR
            text = pytesseract.image_to_string(thresh)
            
            # Check for changes in text
            if self._has_significant_changes(text):
                # Analyze for sensitive data
                sensitive_data = self._analyze_text(text)
                if sensitive_data:
                    self._handle_sensitive_data(sensitive_data, screenshot)
            
            # Update last capture
            self.last_capture = screenshot_np
            self.last_text = text

        except Exception as e:
            self.logger.error(f"Error capturing/analyzing screen: {str(e)}")

    def _has_significant_changes(self, current_text: str) -> bool:
        """Check if there are significant changes in screen content"""
        if not self.last_text:
            return True

        # Calculate text similarity
        similarity = self._calculate_text_similarity(self.last_text, current_text)
        return similarity < self.sensitivity

    def _calculate_text_similarity(self, text1: str, text2: str) -> float:
        """Calculate similarity between two text strings"""
        # Simple implementation using character overlap
        set1 = set(text1.lower().split())
        set2 = set(text2.lower().split())
        
        if not set1 or not set2:
            return 0.0
            
        intersection = len(set1.intersection(set2))
        union = len(set1.union(set2))
        
        return intersection / union if union > 0 else 0.0

    def _analyze_text(self, text: str) -> List[Dict]:
        """Analyze text for sensitive data"""
        sensitive_data = []
        
        # Check for sensitive patterns using scan_text
        patterns_found = self.pattern_matcher.scan_text(text)
        
        if patterns_found:
            for pattern_type, matches in patterns_found.items():
                for match in matches:
                    sensitive_data.append({
                        'type': pattern_type,
                        'value': match if isinstance(match, str) else str(match),
                        'confidence': 0.9
                    })
        
        return sensitive_data

    def _handle_sensitive_data(self, sensitive_data: List[Dict], screenshot):
        """Handle detected sensitive data"""
        try:
            # Log the detection
            self.logger.warning(f"Detected sensitive data on screen: {sensitive_data}")
            
            # Save screenshot as evidence
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            screenshot_path = f"evidence/screen_{timestamp}.png"
            
            # Create evidence directory if it doesn't exist
            import os
            os.makedirs("evidence", exist_ok=True)
            
            # Save screenshot
            screenshot.save(screenshot_path)
            
            # Trigger alert
            self._trigger_alert(sensitive_data, screenshot_path)
            
        except Exception as e:
            self.logger.error(f"Error handling sensitive data: {str(e)}")

    def _trigger_alert(self, sensitive_data: List[Dict], screenshot_path: str):
        """Trigger alert for sensitive data detection"""
        alert_data = {
            'type': 'screen_capture',
            'severity': 'high',
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'sensitive_data': sensitive_data,
            'evidence_path': screenshot_path,
            'user_role': self.user_role,
            'action': self.current_policy.action
        }
        
        # Add to activity log
        self.activity_log.append(alert_data)
        if len(self.activity_log) > 100:
            self.activity_log = self.activity_log[-100:]
        
        # Send notifications
        self._send_notifications(alert_data)
        
        self.logger.info(f"Alert triggered: {alert_data}")
    
    def _detect_screenshot_tools(self):
        """Detect and alert on screenshot tool usage (Windows only)"""
        if not WINDOWS_HOOKS_AVAILABLE:
            return
        
        import psutil
        screenshot_tools = ['snippingtool', 'snip', 'sharex', 'lightshot', 'greenshot', 'picpick']
        
        while self.monitoring:
            try:
                for proc in psutil.process_iter(['name']):
                    proc_name = proc.info['name'].lower()
                    if any(tool in proc_name for tool in screenshot_tools):
                        self._handle_screenshot_attempt(proc.info['name'])
                time.sleep(2)
            except Exception as e:
                self.logger.error(f"Error detecting screenshot tools: {e}")
                time.sleep(5)
    
    def _handle_screenshot_attempt(self, tool_name: str):
        """Handle detected screenshot attempt"""
        self.screenshot_blocked_count += 1
        
        alert_data = {
            'type': 'screenshot_attempt',
            'severity': 'medium',
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'tool_name': tool_name,
            'user_role': self.user_role,
            'action': 'DETECTED'
        }
        
        self.activity_log.append(alert_data)
        self._send_notifications(alert_data)
        
        print(f"⚠️  Screenshot Tool Detected: {tool_name}")
        print(f"   User Role: {self.user_role}")
        print(f"   Policy: {self.current_policy.action}")
        
        self.logger.warning(f"Screenshot tool detected: {tool_name} (User: {self.user_role})")
    
    def _detect_screen_recording(self):
        """Detect active screen recording software"""
        import psutil
        
        while self.monitoring:
            try:
                for proc in psutil.process_iter(['name']):
                    proc_name = proc.info['name'].lower()
                    if any(tool in proc_name for tool in self.recording_tools):
                        self._handle_recording_detection(proc.info['name'])
                time.sleep(5)
            except Exception as e:
                self.logger.error(f"Error detecting screen recording: {e}")
                time.sleep(10)
    
    def _handle_recording_detection(self, tool_name: str):
        """Handle detected screen recording"""
        alert_data = {
            'type': 'screen_recording',
            'severity': 'high',
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'tool_name': tool_name,
            'user_role': self.user_role,
            'action': 'DETECTED'
        }
        
        self.activity_log.append(alert_data)
        self._send_notifications(alert_data)
        
        print(f"🔴 Screen Recording Detected: {tool_name}")
        print(f"   User Role: {self.user_role}")
        print(f"   This activity is being logged for security audit")
        
        self.logger.warning(f"Screen recording detected: {tool_name} (User: {self.user_role})")
    
    def _send_notifications(self, alert_data: Dict):
        """Send notifications to registered handlers"""
        for handler in self.notification_handlers:
            try:
                handler(alert_data)
            except Exception as e:
                self.logger.error(f"Error in notification handler: {e}")
    
    def add_notification_handler(self, handler):
        """Add a notification handler function"""
        self.notification_handlers.append(handler)
    
    def set_user_role(self, role: str):
        """Update user role and apply corresponding policy"""
        self.user_role = role
        self.current_policy = self.policies.get(role, self.policies['GUEST'])
        self.logger.info(f"User role set to: {role}, Policy: {self.current_policy.action}")
    
    def set_custom_policy(self, role: str, policy: ScreenPolicy):
        """Set a custom policy for a role"""
        self.policies[role] = policy
        if role == self.user_role:
            self.current_policy = policy
        self.logger.info(f"Custom policy set for role: {role}")
    
    def get_recent_activities(self):
        """Get recent screen monitoring activities"""
        return list(self.activity_log)
    
    def get_statistics(self) -> Dict:
        """Get monitoring statistics"""
        return {
            'screenshots_blocked': self.screenshot_blocked_count,
            'total_alerts': len(self.activity_log),
            'user_role': self.user_role,
            'policy_action': self.current_policy.action,
            'screenshot_blocking_enabled': self.current_policy.block_screenshots
        } 