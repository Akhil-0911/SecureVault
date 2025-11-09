"""
Email & Upload Monitoring Module
Analyze outgoing emails and file uploads for data leaks

Features:
- Email attachment scanning
- Email body content analysis
- Browser upload detection
- FTP/SFTP upload monitoring
- Cloud service upload detection
- Role-based policy enforcement
- API integration (Gmail, SMTP)
"""

from .email_monitor import EmailMonitor
from .upload_monitor import UploadMonitor, UploadAttempt

__all__ = ['EmailMonitor', 'UploadMonitor', 'UploadAttempt']
