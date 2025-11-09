"""
Clipboard monitoring component for SecureVault
Continuously watches clipboard content to detect sensitive information
Features:
- Real-time clipboard content monitoring
"""
"""
Clipboard monitoring component for SecureVault
Continuously watches clipboard content to detect sensitive information
Features:
- Real-time clipboard content monitoring
- Pattern matching for PII, credit cards, passwords, etc.
- Role-based enforcement policies
- Alert or block based on security policies
- Integration with notification systems
"""

import time
import threading
import pyperclip
import ctypes
from datetime import datetime
from typing import Dict, List, Optional
from src.utils.logger import get_logger
from src.pattern_matcher import PatternMatcher
from src.behavioral_analysis.behavioral_analyzer import BehavioralAnalyzer


class ClipboardPolicy:
    """Clipboard monitoring policy configuration"""
    def __init__(self, role: str, action: str = "ALERT", patterns: List[str] = None):
        """
        Args:
            role: User role (IT, HR, Finance, Executive, etc.)
            action: BLOCK, ALERT, or LOG
            patterns: Specific patterns to monitor for this role
        """
        self.role = role
        self.action = action  # BLOCK, ALERT, LOG
        self.patterns = patterns or []  # Specific patterns for this role
        self.notify_admin = True
        self.notify_user = True


class ClipboardMonitor:
    def __init__(self, config, custom_keywords=None, behavioral_analyzer=None, user_role='GUEST'):
        """
        Initialize clipboard monitor

        Args:
            config: Configuration object
            custom_keywords: List of custom keywords/project names to detect
            behavioral_analyzer: Shared behavioral analyzer instance (optional)
            user_role: Current user's role for policy enforcement
        """
        self.config = config
        self.logger = get_logger(__name__)
        self.user_role = user_role

        # Initialize pattern matcher with custom keywords
        self.pattern_matcher = PatternMatcher(
            patterns=config.sensitive_patterns if hasattr(config, 'sensitive_patterns') else None,
            use_builtin=True,  # Use all built-in patterns
            custom_keywords=custom_keywords or []
        )

        # Use shared behavioral analyzer or create new one
        self.behavioral_analyzer = behavioral_analyzer
        if not self.behavioral_analyzer:
            self.behavioral_analyzer = BehavioralAnalyzer(config)

        self.running = False
        self.thread = None
        self.last_clipboard = ""
        self.access_warning_shown = False
        self.clipboard_available = True  # whether we should try to access the clipboard
        self.clipboard_check_interval = 30  # seconds between availability re-checks when denied
        self.activity_log = []  # Store clipboard activities

        # Policy configuration
        self.policies = self._initialize_default_policies()
        self.current_policy = self.policies.get(user_role, self.policies['GUEST'])
        self.block_sensitive = self.current_policy.action == "BLOCK"

        # Notification handlers
        self.notification_handlers = []

    def _initialize_default_policies(self) -> Dict[str, ClipboardPolicy]:
        """Initialize default role-based policies"""
        return {
            'ADMIN': ClipboardPolicy('ADMIN', action='LOG', patterns=[]),  # Admins can copy anything
            'IT': ClipboardPolicy('IT', action='ALERT', patterns=['api_key', 'password', 'ssh_key']),
            'DEVELOPER': ClipboardPolicy('DEVELOPER', action='ALERT', patterns=['api_key', 'password']),
            'EXECUTIVE': ClipboardPolicy('EXECUTIVE', action='ALERT', patterns=['credit_card', 'ssn', 'aadhaar', 'pan_card']),
            'HR': ClipboardPolicy('HR', action='BLOCK', patterns=['ssn', 'aadhaar', 'pan_card', 'voter_id_india', 'passport_india', 'credit_card', 'email']),
            'FINANCE': ClipboardPolicy('FINANCE', action='BLOCK', patterns=['credit_card', 'bank_account', 'ssn', 'aadhaar', 'pan_card', 'ifsc_code', 'gstin', 'upi_id']),
            'SALES': ClipboardPolicy('SALES', action='BLOCK', patterns=['credit_card', 'ssn', 'aadhaar', 'pan_card', 'api_key']),
            'MARKETING': ClipboardPolicy('MARKETING', action='ALERT', patterns=['credit_card', 'ssn', 'aadhaar']),
            'GUEST': ClipboardPolicy('GUEST', action='BLOCK', patterns=[]),  # Block all sensitive data for guests
        }

    def start(self):
        """Start the clipboard monitoring system"""
        if self.running:
            return

        # Proactively check for admin privileges and log guidance if missing
        try:
            if not self._is_admin():
                # Not fatal — just inform the operator once
                self.logger.warning(
                    "Clipboard monitoring may require elevated privileges on Windows. "
                    "Run the application as administrator to enable full clipboard access."
                )
        except Exception:
            # Non-fatal if the privilege check fails
            pass

        self.running = True
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True
        self.thread.start()

    def stop(self):
        """Stop the clipboard monitoring system"""
        self.running = False
        if self.thread:
            self.thread.join()

    def _run(self):
        """Run the clipboard monitoring system"""
        try:
            self.logger.info("Clipboard monitoring system started")

            while self.running:
                # If clipboard access has been disabled due to previous Access Denied,
                # perform a slow re-check loop instead of hammering the clipboard API.
                if not self.clipboard_available:
                    try:
                        # Try a single lightweight check to see if clipboard is available again
                        _ = pyperclip.paste()
                        # If success, re-enable clipboard processing
                        self.clipboard_available = True
                        self.access_warning_shown = False
                        self.logger.info("Clipboard access restored — resuming clipboard monitoring")
                    except Exception:
                        # Still unavailable — sleep long and retry later
                        time.sleep(self.clipboard_check_interval)
                        continue

                try:
                    # Get current clipboard content
                    current_clipboard = pyperclip.paste()

                    # Check if clipboard content has changed
                    if current_clipboard != self.last_clipboard:
                        self._process_clipboard(current_clipboard)
                        self.last_clipboard = current_clipboard

                    # Sleep to reduce CPU usage
                    time.sleep(0.5)

                except Exception as e:
                    msg = str(e)
                    # Detect an Access Denied condition and disable clipboard polling to avoid log spam
                    if ("Access is denied" in msg or "OpenClipboard" in msg) and not self.access_warning_shown:
                        self.logger.warning(
                            "Clipboard access denied. Please run the application with administrator privileges "
                            "to enable clipboard monitoring. The application will continue running without "
                            "clipboard monitoring."
                        )
                        # Mark as shown so we only warn once per session
                        self.access_warning_shown = True
                        # Disable active clipboard polling, but keep the thread alive for periodic re-checks
                        self.clipboard_available = False
                    else:
                        # For other errors, log at debug level to avoid noisy logs; keep monitoring
                        self.logger.debug(f"Error reading clipboard (non-fatal): {msg}")
                    # Small sleep before next loop iteration
                    time.sleep(1)

        except Exception as e:
            self.logger.error(f"Error in clipboard monitoring system: {str(e)}")
            self.running = False

    def _is_admin(self) -> bool:
        """Return True if running with administrator privileges (Windows).

        Uses shell32.IsUserAnAdmin when available. Fall back to False on any error.
        """
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def _process_clipboard(self, content):
        """
        Process clipboard content for sensitive data with confidence-based detection
        """
        try:
            # Skip empty content
            if not content.strip():
                return

            # Check for sensitive patterns with confidence levels
            all_matches = self.pattern_matcher.scan_text_with_confidence(content)

            if not all_matches:
                return

            # Separate HIGH and MEDIUM confidence matches
            high_confidence = {}
            medium_confidence = {}

            for pattern, data in all_matches.items():
                if data['confidence'] == 'high':
                    high_confidence[pattern] = data['matches']
                elif data['confidence'] == 'medium':
                    medium_confidence[pattern] = data['matches']

            # Filter patterns based on role policy if specified
            if self.current_policy.patterns:
                # Check if base pattern (without _high/_medium suffix) is in policy
                def pattern_matches_policy(pattern_name):
                    # Remove _high or _medium suffix for matching
                    base_pattern = pattern_name.replace('_high', '').replace('_medium', '')
                    return any(base_pattern in policy_pattern or policy_pattern in base_pattern 
                             for policy_pattern in self.current_policy.patterns)

                high_confidence = {k: v for k, v in high_confidence.items() if pattern_matches_policy(k)}
                medium_confidence = {k: v for k, v in medium_confidence.items() if pattern_matches_policy(k)}

            # Track clipboard behavior
            if self.behavioral_analyzer:
                patterns_detected = list(high_confidence.keys()) + list(medium_confidence.keys())
                self.behavioral_analyzer.track_clipboard_event(
                    content_size=len(content),
                    patterns_detected=patterns_detected,
                    user=self.user_role
                )

            # Determine action based on confidence levels
            if high_confidence:
                # HIGH confidence patterns - apply policy action (BLOCK or ALERT)
                action = self.current_policy.action

                # Log the activity
                activity = {
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'content_preview': content[:50] + '...' if len(content) > 50 else content,
                    'patterns_detected': high_confidence,
                    'confidence': 'HIGH',
                    'action': action,
                    'user_role': self.user_role
                }
                self.activity_log.append(activity)

                self.logger.warning(
                    f"HIGH confidence sensitive data in clipboard ({self.user_role}): {high_confidence} - {action}"
                )

                # Handle based on action
                if action == "BLOCK":
                    self._block_clipboard(high_confidence)
                elif action == "ALERT":
                    self._alert_clipboard(high_confidence, content)
                elif action == "LOG":
                    self._log_clipboard(high_confidence)

                # Send notifications
                self._send_notifications(activity)

            elif medium_confidence:
                # MEDIUM confidence patterns - ALERT only (never block)
                activity = {
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'content_preview': content[:50] + '...' if len(content) > 50 else content,
                    'patterns_detected': medium_confidence,
                    'confidence': 'MEDIUM',
                    'action': 'ALERT',
                    'user_role': self.user_role
                }
                self.activity_log.append(activity)

                self.logger.info(
                    f"MEDIUM confidence patterns in clipboard ({self.user_role}): {medium_confidence} - ALERT only"
                )

                # Always alert for medium confidence, never block
                self._alert_clipboard(medium_confidence, content)

                # Send notifications
                self._send_notifications(activity)

            # Keep only last 100 activities
            if len(self.activity_log) > 100:
                self.activity_log = self.activity_log[-100:]

        except Exception as e:
            self.logger.error(f"Error processing clipboard content: {str(e)}")

    def _block_clipboard(self, sensitive_data: Dict):
        """Block clipboard by clearing it"""
        try:
            pyperclip.copy("")  # Clear clipboard
            self.last_clipboard = ""
            self.logger.info("Clipboard cleared - sensitive data blocked")
            print(f"⚠️  BLOCKED: Sensitive data detected and cleared from clipboard!")
            print(f"   Patterns: {', '.join(sensitive_data.keys())}")
            print(f"   Role: {self.user_role}")
        except Exception as e:
            self.logger.error(f"Failed to clear clipboard: {e}")

    def _alert_clipboard(self, sensitive_data: Dict, content: str):
        """Alert on clipboard sensitive data"""
        print(f"⚠️  ALERT: Sensitive data detected in clipboard!")
        print(f"   Patterns: {', '.join(sensitive_data.keys())}")
        print(f"   Role: {self.user_role}")
        print(f"   Preview: {content[:50]}...")

    def _log_clipboard(self, sensitive_data: Dict):
        """Log clipboard activity"""
        self.logger.info(f"Clipboard activity logged ({self.user_role}): {sensitive_data}")

    def _send_notifications(self, activity: Dict):
        """Send notifications to registered handlers"""
        for handler in self.notification_handlers:
            try:
                handler(activity)
            except Exception as e:
                self.logger.error(f"Error in notification handler: {e}")

    def add_notification_handler(self, handler):
        """
        Add a notification handler function
        Handler will be called with activity dict when sensitive data is detected
        """
        self.notification_handlers.append(handler)

    def set_user_role(self, role: str):
        """Update user role and apply corresponding policy"""
        self.user_role = role
        self.current_policy = self.policies.get(role, self.policies['GUEST'])
        self.block_sensitive = self.current_policy.action == "BLOCK"
        self.logger.info(f"User role set to: {role}, Policy: {self.current_policy.action}")

    def set_custom_policy(self, role: str, policy: ClipboardPolicy):
        """Set a custom policy for a role"""
        self.policies[role] = policy
        if role == self.user_role:
            self.current_policy = policy
            self.block_sensitive = policy.action == "BLOCK"
        self.logger.info(f"Custom policy set for role: {role}")

    def get_recent_activities(self):
        """Get recent clipboard activities"""
        return list(self.activity_log)

    def set_block_mode(self, block=True):
        """Set whether to block or just alert on sensitive data"""
        self.block_sensitive = block
        mode = "BLOCK" if block else "ALERT"
        self.logger.info(f"Clipboard monitoring mode set to: {mode}")

    def add_custom_keyword(self, keyword: str):
        """Add a custom keyword to monitor (e.g., internal project name)"""
        self.pattern_matcher.add_custom_keyword(keyword)
        self.logger.info(f"Added custom keyword to clipboard monitoring: {keyword}")

    def add_custom_pattern(self, label: str, pattern: str):
        """Add a custom regex pattern to monitor"""
        self.pattern_matcher.add_custom_pattern(label, pattern)
        self.logger.info(f"Added custom pattern to clipboard monitoring: {label}")

    def get_active_patterns(self):
        """Get list of all active pattern labels"""
        return self.pattern_matcher.get_pattern_labels()