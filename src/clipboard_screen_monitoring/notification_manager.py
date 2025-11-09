"""
Notification Manager for Clipboard & Screen Monitoring
Handles email, Telegram, Slack, and console notifications
"""

import smtplib
import requests
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from typing import Dict, List, Optional
from src.utils.logger import get_logger

class NotificationManager:
    """Manages notifications for clipboard and screen monitoring events"""
    
    def __init__(self, config):
        self.config = config
        self.logger = get_logger(__name__)
        
        # Email settings
        self.email_enabled = bool(config.email_settings.get('smtp_server'))
        self.smtp_server = config.email_settings.get('smtp_server', '')
        self.smtp_port = config.email_settings.get('smtp_port', 587)
        self.smtp_username = config.email_settings.get('smtp_username', '')
        self.smtp_password = config.email_settings.get('smtp_password', '')
        self.admin_email = config.email_settings.get('admin_email', '')
        
        # Telegram settings
        self.telegram_enabled = bool(config.notification_settings.get('telegram_bot_token'))
        self.telegram_token = config.notification_settings.get('telegram_bot_token', '')
        self.telegram_chat_id = config.notification_settings.get('telegram_chat_id', '')
        
        # Slack settings
        self.slack_enabled = bool(config.notification_settings.get('slack_webhook_url'))
        self.slack_webhook = config.notification_settings.get('slack_webhook_url', '')
        
        # Console notifications always enabled
        self.console_enabled = True
        
    def send_notification(self, event_data: Dict):
        """
        Send notification through all enabled channels
        
        Args:
            event_data: Dictionary containing event information
        """
        notification_type = event_data.get('type', 'unknown')
        severity = event_data.get('severity', 'low')
        
        # Format message
        message = self._format_message(event_data)
        subject = f"SecureVault Alert: {notification_type.upper()} - {severity.upper()}"
        
        # Send through all enabled channels
        if self.console_enabled:
            self._send_console(message, severity)
        
        if self.email_enabled:
            self._send_email(subject, message)
        
        if self.telegram_enabled:
            self._send_telegram(message)
        
        if self.slack_enabled:
            self._send_slack(message, severity)
    
    def _format_message(self, event_data: Dict) -> str:
        """Format event data into a readable message"""
        msg_parts = [
            "=== SecureVault DLP Alert ===",
            f"Type: {event_data.get('type', 'Unknown').upper()}",
            f"Severity: {event_data.get('severity', 'Unknown').upper()}",
            f"Timestamp: {event_data.get('timestamp', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}",
            f"User Role: {event_data.get('user_role', 'Unknown')}",
            f"Action: {event_data.get('action', 'Unknown')}",
            ""
        ]
        
        # Add type-specific information
        if event_data.get('type') == 'clipboard':
            patterns = event_data.get('patterns_detected', {})
            msg_parts.extend([
                "Sensitive Data Detected in Clipboard:",
                f"  Patterns: {', '.join(patterns.keys()) if patterns else 'None'}",
                f"  Preview: {event_data.get('content_preview', 'N/A')}"
            ])
        elif event_data.get('type') == 'screen_capture':
            sensitive = event_data.get('sensitive_data', [])
            msg_parts.extend([
                "Sensitive Data Detected on Screen:",
                f"  Data Types: {', '.join([s.get('type', 'Unknown') for s in sensitive])}",
                f"  Evidence: {event_data.get('evidence_path', 'N/A')}"
            ])
        elif event_data.get('type') == 'screenshot_attempt':
            msg_parts.extend([
                "Screenshot Tool Detected:",
                f"  Tool Name: {event_data.get('tool_name', 'Unknown')}"
            ])
        elif event_data.get('type') == 'screen_recording':
            msg_parts.extend([
                "Screen Recording Software Detected:",
                f"  Tool Name: {event_data.get('tool_name', 'Unknown')}"
            ])
        
        msg_parts.append("=" * 30)
        return "\n".join(msg_parts)
    
    def _send_console(self, message: str, severity: str):
        """Send notification to console"""
        try:
            # Color codes for severity
            colors = {
                'critical': '\033[91m',  # Red
                'high': '\033[93m',      # Yellow
                'medium': '\033[94m',    # Blue
                'low': '\033[92m',       # Green
            }
            reset = '\033[0m'
            
            color = colors.get(severity.lower(), reset)
            print(f"\n{color}{message}{reset}\n")
            
        except Exception as e:
            self.logger.error(f"Error sending console notification: {e}")
    
    def _send_email(self, subject: str, message: str):
        """Send email notification"""
        if not self.email_enabled or not self.admin_email:
            return
        
        try:
            msg = MIMEMultipart()
            msg['From'] = self.smtp_username
            msg['To'] = self.admin_email
            msg['Subject'] = subject
            
            msg.attach(MIMEText(message, 'plain'))
            
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_username, self.smtp_password)
                server.send_message(msg)
            
            self.logger.info(f"Email notification sent to {self.admin_email}")
            
        except Exception as e:
            self.logger.error(f"Error sending email notification: {e}")
    
    def _send_telegram(self, message: str):
        """Send Telegram notification"""
        if not self.telegram_enabled:
            return
        
        try:
            url = f"https://api.telegram.org/bot{self.telegram_token}/sendMessage"
            data = {
                'chat_id': self.telegram_chat_id,
                'text': message,
                'parse_mode': 'HTML'
            }
            
            response = requests.post(url, data=data, timeout=10)
            
            if response.status_code == 200:
                self.logger.info("Telegram notification sent successfully")
            else:
                self.logger.error(f"Telegram notification failed: {response.text}")
                
        except Exception as e:
            self.logger.error(f"Error sending Telegram notification: {e}")
    
    def _send_slack(self, message: str, severity: str):
        """Send Slack notification"""
        if not self.slack_enabled:
            return
        
        try:
            # Color based on severity
            colors = {
                'critical': '#FF0000',  # Red
                'high': '#FFA500',      # Orange
                'medium': '#FFFF00',    # Yellow
                'low': '#00FF00',       # Green
            }
            
            payload = {
                'attachments': [
                    {
                        'color': colors.get(severity.lower(), '#808080'),
                        'text': message,
                        'footer': 'SecureVault DLP System',
                        'ts': int(datetime.now().timestamp())
                    }
                ]
            }
            
            response = requests.post(self.slack_webhook, json=payload, timeout=10)
            
            if response.status_code == 200:
                self.logger.info("Slack notification sent successfully")
            else:
                self.logger.error(f"Slack notification failed: {response.text}")
                
        except Exception as e:
            self.logger.error(f"Error sending Slack notification: {e}")
    
    def test_notifications(self):
        """Test all notification channels"""
        test_event = {
            'type': 'test',
            'severity': 'low',
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'user_role': 'ADMIN',
            'action': 'TEST',
            'message': 'This is a test notification from SecureVault DLP'
        }
        
        print("\n🔔 Testing Notification Channels...")
        print("=" * 50)
        
        if self.console_enabled:
            print("✓ Console: Enabled")
        
        if self.email_enabled:
            print(f"✓ Email: Enabled ({self.admin_email})")
        else:
            print("✗ Email: Disabled (no SMTP configuration)")
        
        if self.telegram_enabled:
            print(f"✓ Telegram: Enabled (Chat ID: {self.telegram_chat_id})")
        else:
            print("✗ Telegram: Disabled (no bot token)")
        
        if self.slack_enabled:
            print("✓ Slack: Enabled")
        else:
            print("✗ Slack: Disabled (no webhook URL)")
        
        print("=" * 50)
        print("\nSending test notifications...")
        self.send_notification(test_event)
        print("\n✓ Test complete!")


def create_notification_handler(config):
    """
    Factory function to create a notification handler
    
    Returns a function that can be passed to clipboard/screen monitors
    """
    manager = NotificationManager(config)
    
    def handler(event_data: Dict):
        """Notification handler function"""
        manager.send_notification(event_data)
    
    return handler
