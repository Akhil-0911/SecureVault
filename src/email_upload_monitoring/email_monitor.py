"""
Email monitoring component for SecureVault
"""

import imaplib
import email
import smtplib
import json
import os
from datetime import datetime
from pathlib import Path
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import List, Dict, Optional
from src.utils.logger import get_logger
from src.pattern_matcher import PatternMatcher
from src.security_policy.policy_engine import PolicyEngine, PolicyAction

class EmailMonitor:
    def __init__(self, config):
        self.config = config
        self.logger = get_logger(__name__)
        
        # Initialize pattern matcher with proper configuration
        sensitive_patterns = getattr(config, 'sensitive_patterns', None)
        self.pattern_matcher = PatternMatcher(
            patterns=sensitive_patterns,
            use_builtin=True
        ) if sensitive_patterns else PatternMatcher(use_builtin=True)
        
        self.policy_engine = PolicyEngine(config)
        self.quarantine_dir = getattr(config, 'quarantine_directory', './quarantine')
        if hasattr(config, 'security_settings') and isinstance(config.security_settings, dict):
            self.quarantine_dir = config.security_settings.get('quarantine_directory', './quarantine')
        
        # Email settings
        email_settings = getattr(config, 'email_settings', {})
        if not isinstance(email_settings, dict):
            email_settings = {}
        
        self.smtp_server = email_settings.get('smtp_server', '')
        self.smtp_port = email_settings.get('smtp_port', 587)
        self.smtp_username = email_settings.get('smtp_username', '')
        self.smtp_password = email_settings.get('smtp_password', '')
        
        # IMAP settings
        self.imap_server = email_settings.get('imap_server', '')
        self.imap_port = email_settings.get('imap_port', 993)
        self.imap_username = email_settings.get('imap_username', '')
        self.imap_password = email_settings.get('imap_password', '')
        
        self.monitoring = False
        self.blocked_emails = set()
        
        # Setup logs directory
        self.logs_dir = Path(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))) / 'logs'
        self.logs_dir.mkdir(exist_ok=True)
        self.email_log_file = self.logs_dir / 'email_monitoring.json'

    def start(self):
        """Start email monitoring"""
        try:
            # Test connections
            self._test_smtp_connection()
            self._test_imap_connection()
            
            self.monitoring = True
            self.logger.info("Email monitoring started")
            
        except Exception as e:
            self.logger.error(f"Error starting email monitoring: {str(e)}")
            raise

    def stop(self):
        """Stop email monitoring"""
        self.monitoring = False
        self.logger.info("Email monitoring stopped")

    def _test_smtp_connection(self):
        """Test SMTP connection"""
        try:
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_username, self.smtp_password)
        except Exception as e:
            self.logger.error(f"SMTP connection test failed: {str(e)}")
            raise

    def _test_imap_connection(self):
        """Test IMAP connection"""
        try:
            with imaplib.IMAP4_SSL(self.imap_server, self.imap_port) as imap:
                imap.login(self.imap_username, self.imap_password)
        except Exception as e:
            self.logger.error(f"IMAP connection test failed: {str(e)}")
            raise

    def check_outgoing_email(self, email_data: Dict) -> bool:
        """
        Check outgoing email for policy violations
        Returns True if email should be blocked
        """
        try:
            # Check email content
            content_violations = self._check_content(email_data.get('body', ''))
            
            # Check attachments
            attachment_violations = []
            for attachment in email_data.get('attachments', []):
                violations = self._check_attachment(attachment)
                if violations:
                    attachment_violations.extend(violations)
            
            # Determine status and action
            all_violations = content_violations + attachment_violations
            should_block = len(all_violations) > 0
            
            # Format violations for display
            violations_str = self._format_violations(content_violations, attachment_violations)
            
            # Log to JSON file for dashboard
            self._log_email_to_file(
                email_data=email_data,
                violations=violations_str,
                status="BLOCKED" if should_block else "ALLOWED",
                action="BLOCKED" if should_block else "ALLOWED"
            )
            
            # If any violations found, block the email
            if should_block:
                context = {
                    'type': 'email',
                    'content_violations': content_violations,
                    'attachment_violations': attachment_violations,
                    'recipients': email_data.get('recipients', []),
                    'subject': email_data.get('subject', '')
                }
                self._block_email(email_data)
                self.logger.warning(f"Email blocked - violations: {len(content_violations)} content, {len(attachment_violations)} attachment")
                return True
            
            return False
            
        except Exception as e:
            self.logger.error(f"Error checking outgoing email: {str(e)}")
            return False

    def _check_content(self, content: str) -> List[Dict]:
        """Check email content for sensitive data"""
        try:
            # Check for sensitive patterns
            matches = self.pattern_matcher.scan_text(content)
            
            violations = []
            if matches:  # Only iterate if matches is not None
                for pattern_type, pattern_matches in matches.items():
                    violations.append({
                        'type': 'content',
                        'pattern_type': pattern_type,
                        'confidence': 'high'
                    })
            
            return violations
            
        except Exception as e:
            self.logger.error(f"Error checking email content: {str(e)}")
            return []

    def _check_attachment(self, attachment: Dict) -> List[Dict]:
        """Check email attachment for sensitive data"""
        try:
            violations = []
            
            # Check file type
            if not self._is_allowed_file_type(attachment.get('filename', '')):
                violations.append({
                    'type': 'attachment',
                    'reason': 'disallowed_file_type',
                    'filename': attachment.get('filename', '')
                })
            
            # Check file size
            email_settings = getattr(self.config, 'email_settings', {})
            if not isinstance(email_settings, dict):
                email_settings = {}
            max_size = email_settings.get('max_attachment_size', 10485760)
            
            if attachment.get('size', 0) > max_size:
                violations.append({
                    'type': 'attachment',
                    'reason': 'file_too_large',
                    'filename': attachment.get('filename', '')
                })
            
            # Check content if text file
            if self._is_text_file(attachment.get('filename', '')):
                content = attachment.get('content', '')
                matches = self.pattern_matcher.scan_text(content)
                if matches:  # Only iterate if matches is not None
                    for pattern_type, pattern_matches in matches.items():
                        violations.append({
                            'type': 'attachment_content',
                            'pattern_type': pattern_type,
                            'confidence': 'high',
                            'filename': attachment.get('filename', '')
                        })
            
            return violations
            
        except Exception as e:
            self.logger.error(f"Error checking attachment: {str(e)}")
            return []

    def _is_allowed_file_type(self, filename: str) -> bool:
        """Check if file type is allowed"""
        email_settings = getattr(self.config, 'email_settings', {})
        if not isinstance(email_settings, dict):
            email_settings = {}
        
        allowed_extensions = email_settings.get('allowed_attachments', [])
        if not allowed_extensions:
            return True
            
        extension = filename.lower().split('.')[-1]
        return extension in allowed_extensions

    def _is_text_file(self, filename: str) -> bool:
        """Check if file is a text file"""
        text_extensions = ['.txt', '.csv', '.log', '.md', '.json', '.xml', '.html', '.htm']
        extension = filename.lower().split('.')[-1]
        return f'.{extension}' in text_extensions

    def _block_email(self, email_data: Dict):
        """Block email from being sent"""
        try:
            # Add to blocked emails set
            self.blocked_emails.add(email_data.get('message_id', ''))
            
            # Log blocking action
            self.logger.warning(f"Blocked email: {email_data.get('subject', '')}")
            
        except Exception as e:
            self.logger.error(f"Error blocking email: {str(e)}")

    def _alert_violation(self, context: Dict):
        """Send alert for email violation"""
        try:
            # TODO: Implement alert notification system
            self.logger.warning(f"Email violation alert: {context}")
            
        except Exception as e:
            self.logger.error(f"Error sending alert: {str(e)}")

    def _log_violation(self, context: Dict):
        """Log email violation"""
        try:
            self.logger.info(f"Email violation logged: {context}")
            
        except Exception as e:
            self.logger.error(f"Error logging violation: {str(e)}")

    def is_blocked(self, message_id: str) -> bool:
        """Check if email is blocked"""
        return message_id in self.blocked_emails
    
    def _format_violations(self, content_violations: List[Dict], attachment_violations: List[Dict]) -> str:
        """Format violations into a readable string"""
        violations = []
        
        # Group content violations by pattern type
        content_patterns = {}
        for v in content_violations:
            pattern_type = v.get('pattern_type', 'unknown')
            content_patterns[pattern_type] = content_patterns.get(pattern_type, 0) + 1
        
        # Add content violations
        for pattern_type, count in content_patterns.items():
            violations.append(f"{pattern_type}: {count} found")
        
        # Group attachment violations by filename and pattern
        attachment_patterns = {}
        for v in attachment_violations:
            if v.get('type') == 'attachment_content':
                filename = v.get('filename', 'unknown')
                pattern_type = v.get('pattern_type', 'unknown')
                key = f"{pattern_type} in {filename}"
                attachment_patterns[key] = attachment_patterns.get(key, 0) + 1
            elif v.get('type') == 'attachment':
                reason = v.get('reason', 'violation')
                filename = v.get('filename', 'unknown')
                violations.append(f"{reason}: {filename}")
        
        # Add attachment content violations
        for key, count in attachment_patterns.items():
            violations.append(f"{key}: {count} found")
        
        return ', '.join(violations) if violations else 'None'
    
    def _log_email_to_file(self, email_data: Dict, violations: str, status: str, action: str):
        """Log email event to JSON file for dashboard integration"""
        try:
            # Read existing data
            if self.email_log_file.exists():
                with open(self.email_log_file, 'r') as f:
                    data = json.load(f)
            else:
                data = {"emails": []}
            
            # Create email event
            email_event = {
                "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                "subject": email_data.get('subject', 'No Subject'),
                "recipients": email_data.get('recipients', 'Unknown'),
                "status": status,
                "violations": violations,
                "action": action
            }
            
            # Add to emails list
            data["emails"].append(email_event)
            
            # Write back to file
            with open(self.email_log_file, 'w') as f:
                json.dump(data, f, indent=2)
                
        except Exception as e:
            self.logger.error(f"Error logging email to file: {str(e)}") 