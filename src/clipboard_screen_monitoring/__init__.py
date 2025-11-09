"""
Clipboard & Screen Monitoring Module
Detects copy-paste of confidential data and screen captures
Features:
- Real-time clipboard monitoring with pattern detection
- Screen content monitoring with OCR
- Screenshot and screen recording detection
- Role-based policies (BLOCK, ALERT, LOG)
- Multi-channel notifications (Email, Telegram, Slack, Console)
"""

from .clipboard_monitor import ClipboardMonitor, ClipboardPolicy
from .screen_monitor import ScreenMonitor, ScreenPolicy
from .notification_manager import NotificationManager, create_notification_handler

__all__ = [
    'ClipboardMonitor', 
    'ClipboardPolicy',
    'ScreenMonitor',
    'ScreenPolicy',
    'NotificationManager',
    'create_notification_handler'
]
