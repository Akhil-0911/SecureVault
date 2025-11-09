"""
File classification component for SecureVault
"""

import os
import mimetypes
from typing import Dict, Optional
from src.utils.logger import get_logger

# Try to import magic, but make it optional
try:
    import magic
    MAGIC_AVAILABLE = True
except (ImportError, OSError):
    MAGIC_AVAILABLE = False
    print("Warning: python-magic not available, using mimetypes fallback")

class FileClassifier:
    def __init__(self):
        self.logger = get_logger(__name__)
        
        # Only initialize magic if available
        if MAGIC_AVAILABLE:
            try:
                self.mime = magic.Magic(mime=True)
            except Exception as e:
                self.logger.warning(f"Failed to initialize libmagic: {e}")
                self.mime = None
        else:
            self.mime = None
        
        # Initialize MIME type mappings
        mimetypes.init()
        
        # Define sensitive file categories
        self.sensitive_categories = {
            'document': ['.doc', '.docx', '.pdf', '.txt', '.rtf'],
            'spreadsheet': ['.xls', '.xlsx', '.csv'],
            'presentation': ['.ppt', '.pptx'],
            'code': ['.py', '.java', '.cpp', '.js', '.php', '.rb'],
            'database': ['.db', '.sqlite', '.sql'],
            'archive': ['.zip', '.rar', '.7z', '.tar', '.gz'],
            'image': ['.jpg', '.jpeg', '.png', '.gif', '.bmp'],
            'video': ['.mp4', '.avi', '.mov', '.wmv'],
            'audio': ['.mp3', '.wav', '.ogg', '.flac'],
        }

    def classify_file(self, file_path: str) -> Dict[str, str]:
        """
        Classify a file based on its content and extension
        Returns a dictionary with classification information
        """
        try:
            # Get file extension
            _, ext = os.path.splitext(file_path.lower())
            
            # Get MIME type - use magic if available, otherwise use mimetypes
            if self.mime:
                try:
                    mime_type = self.mime.from_file(file_path)
                except:
                    mime_type = mimetypes.guess_type(file_path)[0] or 'application/octet-stream'
            else:
                mime_type = mimetypes.guess_type(file_path)[0] or 'application/octet-stream'
            
            # Get file size
            size = os.path.getsize(file_path)
            
            # Determine category
            category = self._get_category(ext)
            
            # Determine sensitivity level
            sensitivity = self._get_sensitivity_level(category, mime_type)
            
            return {
                'path': file_path,
                'extension': ext,
                'mime_type': mime_type,
                'size': size,
                'category': category,
                'sensitivity': sensitivity
            }
            
        except Exception as e:
            self.logger.error(f"Error classifying file {file_path}: {str(e)}")
            return {
                'path': file_path,
                'error': str(e)
            }

    def _get_category(self, extension: str) -> str:
        """
        Determine file category based on extension
        """
        for category, extensions in self.sensitive_categories.items():
            if extension in extensions:
                return category
        return 'other'

    def _get_sensitivity_level(self, category: str, mime_type: str) -> str:
        """
        Determine file sensitivity level based on category and MIME type
        """
        # High sensitivity categories
        if category in ['document', 'spreadsheet', 'database', 'code']:
            return 'high'
            
        # Medium sensitivity categories
        if category in ['presentation', 'archive']:
            return 'medium'
            
        # Low sensitivity categories
        if category in ['image', 'video', 'audio']:
            return 'low'
            
        return 'unknown'

    def is_sensitive_category(self, category: str) -> bool:
        """
        Check if a file category is considered sensitive
        """
        return category in ['document', 'spreadsheet', 'database', 'code'] 
