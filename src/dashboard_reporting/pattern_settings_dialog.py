"""
Pattern Settings Dialog for managing custom keywords and regex patterns
"""

from PyQt5.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QLabel, 
                             QPushButton, QLineEdit, QListWidget, QGroupBox,
                             QTextEdit, QMessageBox, QInputDialog)
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont
import re


class PatternSettingsDialog(QDialog):
    def __init__(self, file_monitor, clipboard_monitor, parent=None):
        super().__init__(parent)
        self.file_monitor = file_monitor
        self.clipboard_monitor = clipboard_monitor
        self.init_ui()
    
    def init_ui(self):
        """Initialize the dialog UI"""
        self.setWindowTitle("Pattern & Keyword Settings")
        self.setMinimumSize(800, 600)
        self.setStyleSheet("""
            QDialog {
                background-color: #f5f6fa;
            }
            QGroupBox {
                font-size: 11pt;
                font-weight: bold;
                border: 2px solid #3498db;
                border-radius: 8px;
                margin-top: 12px;
                padding-top: 12px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
            }
            QPushButton {
                background-color: #3498db;
                color: white;
                border: none;
                border-radius: 4px;
                padding: 8px 16px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #2980b9;
            }
            QPushButton:pressed {
                background-color: #1f6391;
            }
            QLineEdit, QTextEdit {
                border: 1px solid #bdc3c7;
                border-radius: 4px;
                padding: 6px;
                background-color: white;
            }
            QListWidget {
                border: 1px solid #bdc3c7;
                border-radius: 4px;
                background-color: white;
            }
        """)
        
        layout = QVBoxLayout(self)
        
        # Header
        header = QLabel("Configure Custom Keywords & Patterns")
        header_font = QFont("Segoe UI", 14, QFont.Bold)
        header.setFont(header_font)
        header.setStyleSheet("color: #2c3e50; padding: 10px;")
        layout.addWidget(header)
        
        # Description
        desc = QLabel(
            "Add custom keywords (project names, internal codes) and regex patterns "
            "to detect sensitive information specific to your organization."
        )
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #7f8c8d; padding: 0 10px 10px 10px;")
        layout.addWidget(desc)
        
        # Custom Keywords Section
        keywords_group = QGroupBox("Custom Keywords")
        keywords_layout = QVBoxLayout()
        
        keywords_desc = QLabel(
            "Add keywords like internal project names, company codes, etc. "
            "These will be detected in files and clipboard (case-insensitive)."
        )
        keywords_desc.setWordWrap(True)
        keywords_desc.setStyleSheet("color: #7f8c8d; font-weight: normal;")
        keywords_layout.addWidget(keywords_desc)
        
        # Keyword input
        keyword_input_layout = QHBoxLayout()
        self.keyword_input = QLineEdit()
        self.keyword_input.setPlaceholderText("Enter keyword (e.g., ProjectX, ACME2024)")
        keyword_input_layout.addWidget(self.keyword_input)
        
        add_keyword_btn = QPushButton("➕ Add Keyword")
        add_keyword_btn.clicked.connect(self.add_keyword)
        keyword_input_layout.addWidget(add_keyword_btn)
        keywords_layout.addLayout(keyword_input_layout)
        
        # Keywords list
        self.keywords_list = QListWidget()
        self.load_keywords()
        keywords_layout.addWidget(self.keywords_list)
        
        # Remove keyword button
        remove_keyword_btn = QPushButton("🗑️ Remove Selected")
        remove_keyword_btn.clicked.connect(self.remove_keyword)
        keywords_layout.addWidget(remove_keyword_btn)
        
        keywords_group.setLayout(keywords_layout)
        layout.addWidget(keywords_group)
        
        # Custom Patterns Section
        patterns_group = QGroupBox("Custom Regex Patterns")
        patterns_layout = QVBoxLayout()
        
        patterns_desc = QLabel(
            "Add custom regex patterns for advanced detection. "
            "Examples: product codes, serial numbers, custom ID formats."
        )
        patterns_desc.setWordWrap(True)
        patterns_desc.setStyleSheet("color: #7f8c8d; font-weight: normal;")
        patterns_layout.addWidget(patterns_desc)
        
        # Pattern input
        pattern_label_layout = QHBoxLayout()
        pattern_label_layout.addWidget(QLabel("Pattern Name:"))
        self.pattern_label_input = QLineEdit()
        self.pattern_label_input.setPlaceholderText("e.g., serial_number")
        pattern_label_layout.addWidget(self.pattern_label_input)
        patterns_layout.addLayout(pattern_label_layout)
        
        pattern_regex_layout = QHBoxLayout()
        pattern_regex_layout.addWidget(QLabel("Regex Pattern:"))
        self.pattern_regex_input = QLineEdit()
        self.pattern_regex_input.setPlaceholderText(r"e.g., SN-\d{6}-[A-Z]{2}")
        pattern_regex_layout.addWidget(self.pattern_regex_input)
        patterns_layout.addLayout(pattern_regex_layout)
        
        add_pattern_btn = QPushButton("➕ Add Pattern")
        add_pattern_btn.clicked.connect(self.add_pattern)
        patterns_layout.addWidget(add_pattern_btn)
        
        # Patterns list
        self.patterns_list = QListWidget()
        self.load_patterns()
        patterns_layout.addWidget(self.patterns_list)
        
        # Remove pattern button
        remove_pattern_btn = QPushButton("🗑️ Remove Selected")
        remove_pattern_btn.clicked.connect(self.remove_pattern)
        patterns_layout.addWidget(remove_pattern_btn)
        
        patterns_group.setLayout(patterns_layout)
        layout.addWidget(patterns_group)
        
        # Dialog buttons
        button_layout = QHBoxLayout()
        button_layout.addStretch()
        
        close_btn = QPushButton("Close")
        close_btn.setStyleSheet("""
            QPushButton {
                background-color: #95a5a6;
            }
            QPushButton:hover {
                background-color: #7f8c8d;
            }
        """)
        close_btn.clicked.connect(self.accept)
        button_layout.addWidget(close_btn)
        
        layout.addLayout(button_layout)
    
    def load_keywords(self):
        """Load current keywords into the list"""
        self.keywords_list.clear()
        if self.file_monitor:
            patterns = self.file_monitor.get_active_patterns()
            keywords = [p.replace('keyword_', '').replace('_', ' ') 
                       for p in patterns if p.startswith('keyword_')]
            self.keywords_list.addItems(keywords)
    
    def load_patterns(self):
        """Load current custom patterns into the list"""
        self.patterns_list.clear()
        if self.file_monitor:
            patterns = self.file_monitor.get_active_patterns()
            # Filter out built-in and keyword patterns
            builtin = ['email', 'ssn', 'phone_us', 'phone_international', 'credit_card', 
                      'credit_card_amex', 'credit_card_visa', 'credit_card_mastercard',
                      'iban', 'routing_number', 'passport_us', 'drivers_license', 'tax_id',
                      'api_key_generic', 'aws_access_key', 'aws_secret_key', 'github_token',
                      'github_oauth', 'google_api_key', 'slack_token', 'stripe_key',
                      'openai_api_key', 'jwt_token', 'password_pattern', 'bearer_token',
                      'basic_auth', 'connection_string', 'database_url', 'ipv4', 'ipv6',
                      'mac_address', 'medical_record', 'health_insurance', 'url_with_creds',
                      'private_key', 'ssh_key']
            custom_patterns = [p for p in patterns 
                             if not p.startswith('keyword_') and p not in builtin]
            self.patterns_list.addItems(custom_patterns)
    
    def add_keyword(self):
        keyword = self.keyword_input.text().strip()
        if not keyword:
            QMessageBox.warning(self, "Invalid Input", "Please enter a keyword.")
            return
        
        # Add to both monitors
        if self.file_monitor:
            self.file_monitor.add_custom_keyword(keyword)
        if self.clipboard_monitor:
            self.clipboard_monitor.add_custom_keyword(keyword)
        
        self.load_keywords()
        self.keyword_input.clear()
        
        QMessageBox.information(
            self, "Success", 
            f"Keyword '{keyword}' added to monitoring."
        )
    
    def remove_keyword(self):
        current_item = self.keywords_list.currentItem()
        if not current_item:
            QMessageBox.warning(self, "No Selection", "Please select a keyword to remove.")
            return
        
        keyword = current_item.text()
        label = f"keyword_{keyword.lower().replace(' ', '_')}"
        
        # Remove from both monitors
        if self.file_monitor:
            self.file_monitor.pattern_matcher.remove_pattern(label)
        if self.clipboard_monitor:
            self.clipboard_monitor.pattern_matcher.remove_pattern(label)
        
        self.load_keywords()
        
        QMessageBox.information(
            self, "Success", 
            f"Keyword '{keyword}' removed from monitoring."
        )
    
    def add_pattern(self):
        label = self.pattern_label_input.text().strip()
        pattern = self.pattern_regex_input.text().strip()
        
        if not label or not pattern:
            QMessageBox.warning(self, "Invalid Input", 
                              "Please enter both pattern name and regex.")
            return
        
        # Validate regex
        try:
            re.compile(pattern)
        except re.error as e:
            QMessageBox.critical(self, "Invalid Regex", 
                               f"Invalid regex pattern: {str(e)}")
            return
        
        # Add to both monitors
        if self.file_monitor:
            self.file_monitor.add_custom_pattern(label, pattern)
        if self.clipboard_monitor:
            self.clipboard_monitor.add_custom_pattern(label, pattern)
        
        self.load_patterns()
        self.pattern_label_input.clear()
        self.pattern_regex_input.clear()
        
        QMessageBox.information(
            self, "Success", 
            f"Pattern '{label}' added to monitoring."
        )
    
    def remove_pattern(self):
        current_item = self.patterns_list.currentItem()
        if not current_item:
            QMessageBox.warning(self, "No Selection", 
                              "Please select a pattern to remove.")
            return
        
        label = current_item.text()
        
        # Remove from both monitors
        if self.file_monitor:
            self.file_monitor.pattern_matcher.remove_pattern(label)
        if self.clipboard_monitor:
            self.clipboard_monitor.pattern_matcher.remove_pattern(label)
        
        self.load_patterns()
        
        QMessageBox.information(
            self, "Success", 
            f"Pattern '{label}' removed from monitoring."
        )
