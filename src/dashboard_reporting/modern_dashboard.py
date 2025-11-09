"""
SecureVault DLP System - Modern Dashboard
Enterprise-grade real-time monitoring interface with advanced visualization

Features:
- 8 specialized monitoring tabs
- Real-time data simulation with thread-safe updates
- Real file monitoring integration
- Professional UI with color-coded severity indicators
- PDF and CSV report generation
- USB Rubber Ducky attack detection
- Behavioral anomaly analysis
"""

from datetime import datetime
from PyQt5.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QTabWidget,
    QTableWidget, QTableWidgetItem, QPushButton, QLabel, QFrame,
    QStatusBar, QApplication, QMessageBox
)
from PyQt5.QtCore import Qt, QTimer, pyqtSignal, QObject
from PyQt5.QtGui import QFont, QColor, QPalette
import threading
import time
import random
import csv
import os
import json
import sys
import subprocess
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch

# Import real monitoring components
try:
    from src.file_monitoring.file_monitor import FileMonitor
    from src.clipboard_screen_monitoring.clipboard_monitor import ClipboardMonitor
    from src.email_upload_monitoring.email_monitor import EmailMonitor
    from src.utils.config import load_config
    from src.dashboard_reporting.pattern_settings_dialog import PatternSettingsDialog
    MONITORING_AVAILABLE = True
except ImportError as e:
    print(f"Warning: Real monitoring not available: {e}")
    MONITORING_AVAILABLE = False


class SignalEmitter(QObject):
    """Thread-safe signal emitter for updating GUI from worker threads"""
    update_signal = pyqtSignal(str, list)


class ModernDashboard(QMainWindow):
    """
    Modern Dashboard for SecureVault DLP System
    
    Provides real-time monitoring across 8 security domains:
    1. Dashboard Overview
    2. Data Classification
    3. File Monitoring
    4. Clipboard Monitoring
    5. Behavioral Analysis
    6. Security Policies
    7. External Drives & USB Monitoring
    8. Email Monitoring
    """
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SecureVault DLP System - Real-Time Dashboard")
        self.setGeometry(100, 100, 1600, 900)
        
        # Data structures
        self.all_events = []  # Store all events for reporting
        self.monitoring_active = False
        self.last_activity_count = 0  # Track how many file activities we've already processed
        self.last_clipboard_count = 0  # Track how many clipboard activities we've already processed
        self.last_email_count = 0  # Track how many emails we've already processed
        self.last_drive_count = 0  # Track how many drive events we've already processed
        
        # Real monitoring components
        self.file_monitor = None
        self.clipboard_monitor = None
        self.email_monitor = None
        self.drive_monitor = None
        self.config = None
        
        # Custom keywords for monitoring (internal project names, etc.)
        self.custom_keywords = []
        
        if MONITORING_AVAILABLE:
            try:
                self.config = load_config()
                
                # Load custom keywords from config if available
                if hasattr(self.config, 'custom_keywords'):
                    self.custom_keywords = self.config.custom_keywords
                
                # Initialize file monitor with behavioral analysis enabled
                self.file_monitor = FileMonitor(
                    self.config, 
                    custom_keywords=self.custom_keywords,
                    enable_behavioral_analysis=True
                )
                
                # Share behavioral analyzer with clipboard monitor
                behavioral_analyzer = self.file_monitor.behavioral_analyzer if self.file_monitor else None
                self.clipboard_monitor = ClipboardMonitor(
                    self.config, 
                    custom_keywords=self.custom_keywords,
                    behavioral_analyzer=behavioral_analyzer
                )
                
                # Initialize email monitor
                self.email_monitor = EmailMonitor(self.config)
                
                # Initialize drive monitor with policy engine
                from src.security_policy.policy_engine import PolicyEngine
                from src.drive_monitoring.drive_monitor import DriveMonitor
                
                self.policy_engine = PolicyEngine(self.config)
                self.drive_monitor = DriveMonitor(self.config, self.policy_engine)
                
                print("✓ File monitor initialized successfully")
                print("✓ Clipboard monitor initialized successfully")
                print("✓ Email monitor initialized successfully")
                print("✓ Drive monitor initialized successfully")
                print("✓ Behavioral analysis enabled")
                
                # Print active patterns count
                if self.file_monitor:
                    pattern_count = len(self.file_monitor.get_active_patterns())
                    print(f"  → Monitoring {pattern_count} patterns (including custom keywords)")
                    
                    # Print behavioral thresholds
                    thresholds = self.file_monitor.get_behavioral_thresholds()
                    if thresholds:
                        print(f"  → Behavioral thresholds configured: {len(thresholds)} checks")
                    
                    # Print behavioral thresholds
                    thresholds = self.file_monitor.get_behavioral_thresholds()
                    if thresholds:
                        print(f"  → Behavioral thresholds configured: {len(thresholds)} checks")
            except Exception as e:
                print(f"✗ Failed to initialize monitors: {e}")
                self.file_monitor = None
                self.clipboard_monitor = None
        
        # Timer for updating real file monitor data (will be initialized in init_ui)
        self.monitor_update_timer = None
        
        # Signal emitter for thread-safe updates
        self.signal_emitter = SignalEmitter()
        self.signal_emitter.update_signal.connect(self.update_table)
        
        # Initialize UI
        self.init_ui()
    
    def format_timestamp(self, timestamp_str):
        """
        Format timestamp to HH:MM:SS dd-mm-yyyy format
        Accepts various input formats and converts them consistently
        """
        try:
            # Handle datetime object
            if isinstance(timestamp_str, datetime):
                dt = timestamp_str
            else:
                # Try parsing different common formats
                timestamp_str = str(timestamp_str)
                
                # Try ISO format (YYYY-MM-DD HH:MM:SS)
                if 'T' in timestamp_str:
                    dt = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
                elif '-' in timestamp_str and ':' in timestamp_str:
                    # Format: YYYY-MM-DD HH:MM:SS
                    dt = datetime.strptime(timestamp_str[:19], '%Y-%m-%d %H:%M:%S')
                else:
                    # If parsing fails, return original
                    return timestamp_str
            
            # Format as HH:MM:SS dd-mm-yyyy
            return dt.strftime('%H:%M:%S %d-%m-%Y')
        except Exception as e:
            # If anything goes wrong, return original string
            return str(timestamp_str)
        
    def init_ui(self):
        """Initialize the main user interface"""
        # Initialize timer for real monitoring updates
        self.monitor_update_timer = QTimer()
        self.monitor_update_timer.timeout.connect(self.update_monitoring_data)
        
        # Set application palette for modern look
        palette = QPalette()
        palette.setColor(QPalette.Window, QColor(245, 246, 250))  # #f5f6fa
        self.setPalette(palette)
        
        # Create central widget and main layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        # Create header
        self.create_header(main_layout)
        
        # Create tab widget
        self.create_tabs(main_layout)
        
        # Create control bar
        self.create_control_bar(main_layout)
        
        # Create status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("System Ready")
        self.status_bar.setStyleSheet("""
            QStatusBar {
                background-color: #2c3e50;
                color: #ecf0f1;
                font-size: 9pt;
                padding: 5px 10px;
            }
        """)
        
    def create_header(self, layout):
        """Create modern header"""
        header = QFrame()
        header.setObjectName("header")
        header.setFixedHeight(80)
        header.setStyleSheet("""
            #header {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #2c3e50, stop:1 #34495e);
                border-bottom: 3px solid #3498db;
                padding: 15px 25px;
            }
        """)
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(10, 5, 20, 5)
        header_layout.setSpacing(20)
        
        # Title
        title = QLabel("SecureVault DLP System")
        title.setStyleSheet("color: white; font-size: 20pt; font-weight: bold;")
        title_font = QFont("Segoe UI", 20, QFont.Bold)
        title.setFont(title_font)
        title.setMinimumWidth(400)
        header_layout.addWidget(title)
        
        header_layout.addStretch()
        
        # Status container for better spacing
        status_container = QWidget()
        status_layout = QHBoxLayout(status_container)
        status_layout.setContentsMargins(0, 0, 0, 0)
        status_layout.setSpacing(10)
        
        # Status indicator
        self.status_indicator = QLabel("●")
        self.status_indicator.setStyleSheet("color: #95a5a6; font-size: 18pt;")
        status_font = QFont("Arial", 18)
        self.status_indicator.setFont(status_font)
        status_layout.addWidget(self.status_indicator)
        
        self.status_text = QLabel("System Stopped")
        self.status_text.setStyleSheet("color: white; font-size: 11pt; font-weight: bold;")
        status_text_font = QFont("Segoe UI", 11, QFont.Bold)
        self.status_text.setFont(status_text_font)
        self.status_text.setMinimumWidth(150)
        status_layout.addWidget(self.status_text)
        
        header_layout.addWidget(status_container)
        status_text_font = QFont("Segoe UI", 12)
        self.status_text.setFont(status_text_font)
        header_layout.addWidget(self.status_text)
        
        layout.addWidget(header)
        
    def create_tabs(self, layout):
        """Create tab widget with all monitoring tabs"""
        self.tab_widget = QTabWidget()
        
        # Set font for tab labels to ensure proper sizing
        tab_font = QFont("Segoe UI", 10, QFont.Bold)
        self.tab_widget.setFont(tab_font)
        
        self.tab_widget.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #dfe4ea;
                background: white;
                border-radius: 8px;
                margin-top: -1px;
            }
            QTabBar::tab {
                background: #ecf0f1;
                color: #2c3e50;
                padding: 12px 20px;
                margin-right: 4px;
                border-top-left-radius: 8px;
                border-top-right-radius: 8px;
                font-size: 10pt;
                font-weight: bold;
                min-width: 100px;
            }
            QTabBar::tab:selected {
                background: white;
                color: #3498db;
                border-bottom: 3px solid #3498db;
            }
            QTabBar::tab:hover {
                background: #d5dbdb;
            }
        """)
        
        # Create all tabs
        self.create_overview_tab()
        self.create_classification_tab()
        self.create_monitoring_tab()
        self.create_clipboard_tab()
        self.create_behavioral_tab()
        self.create_policy_tab()
        self.create_external_drives_tab()
        self.create_email_monitoring_tab()
        
        layout.addWidget(self.tab_widget)
        
    def create_overview_tab(self):
        """Create dashboard overview tab"""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Title
        title = QLabel("Recent Activity")
        title.setStyleSheet("font-size: 16pt; font-weight: bold; color: #2c3e50; padding: 5px 0px 15px 0px;")
        layout.addWidget(title)
        
        # Overview table with new column structure
        self.overview_table = self.create_table(
            ["Time", "Type", "Severity", "Description", "Status"],
            [120, 150, 100, 800, 120]
        )
        layout.addWidget(self.overview_table)
        
        self.tab_widget.addTab(tab, "Dashboard")
        
    def create_classification_tab(self):
        """Create data classification tab"""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Title
        title = QLabel("File Classification & Pattern Detection")
        title.setStyleSheet("font-size: 16pt; font-weight: bold; color: #2c3e50; padding: 5px 0px 15px 0px;")
        layout.addWidget(title)
        
        # Classification table
        self.classification_table = self.create_table(
            ["Time", "File Name", "Classification", "Patterns", "Risk Level", "Status"],
            [140, 250, 150, 250, 120, 120]
        )
        layout.addWidget(self.classification_table)
        
        self.tab_widget.addTab(tab, "Data Classification")
        
    def create_monitoring_tab(self):
        """Create file monitoring tab"""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Title
        title = QLabel("Real-Time File Monitoring")
        title.setStyleSheet("font-size: 16pt; font-weight: bold; color: #2c3e50; padding: 5px 0px 15px 0px;")
        layout.addWidget(title)
        
        # Monitoring table
        self.monitoring_table = self.create_table(
            ["Time", "User", "File Name", "Operation", "Process", "Status"],
            [140, 200, 350, 120, 150, 120]
        )
        layout.addWidget(self.monitoring_table)
        
        self.tab_widget.addTab(tab, "File Monitoring")
        
    def create_clipboard_tab(self):
        """Create clipboard monitoring tab"""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Title
        title = QLabel("Clipboard Monitoring")
        title.setStyleSheet("font-size: 16pt; font-weight: bold; color: #2c3e50; padding: 5px 0px 15px 0px;")
        layout.addWidget(title)
        
        # Clipboard table
        self.clipboard_table = self.create_table(
            ["Time", "Content Preview", "Pattern Type", "Severity", "Action"],
            [140, 400, 200, 120, 120]
        )
        layout.addWidget(self.clipboard_table)
        
        self.tab_widget.addTab(tab, "Clipboard Monitoring")
        

        
    def create_behavioral_tab(self):
        """Create behavioral analysis tab"""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Title
        title = QLabel("Behavioral Analysis & Anomaly Detection")
        title.setStyleSheet("font-size: 16pt; font-weight: bold; color: #2c3e50; padding: 5px 0px 15px 0px;")
        layout.addWidget(title)
        
        # Behavioral table
        self.behavioral_table = self.create_table(
            ["Time", "User", "Activity", "Risk Score", "Anomaly Type", "Severity", "Action"],
            [120, 150, 250, 100, 200, 100, 120]
        )
        layout.addWidget(self.behavioral_table)
        
        self.tab_widget.addTab(tab, "Behavioral Analysis")
        
    def create_policy_tab(self):
        """Create security policies tab"""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Title
        title = QLabel("Security Policy Enforcement")
        title.setStyleSheet("font-size: 16pt; font-weight: bold; color: #2c3e50; padding: 5px 0px 15px 0px;")
        layout.addWidget(title)
        
        # Policy table
        self.policy_table = self.create_table(
            ["Time", "Policy Name", "Department", "Violation", "Action", "Status"],
            [140, 200, 150, 380, 120, 120]
        )
        layout.addWidget(self.policy_table)
        
        self.tab_widget.addTab(tab, "Security Policies")
        
    def create_external_drives_tab(self):
        """Create external drives monitoring tab"""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Title
        title = QLabel("External Drives & USB Monitoring")
        title.setStyleSheet("font-size: 16pt; font-weight: bold; color: #2c3e50; padding: 5px 0px 15px 0px;")
        layout.addWidget(title)
        
        # Drives table
        self.drives_table = self.create_table(
            ["Time", "Drive ID", "Type", "File Transfer", "Data Size", "Status"],
            [140, 140, 150, 380, 140, 160]
        )
        layout.addWidget(self.drives_table)
        
        self.tab_widget.addTab(tab, "External Drives")
        
    def create_email_monitoring_tab(self):
        """Create email monitoring tab"""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Title
        title = QLabel("Email Monitoring & DLP")
        title.setStyleSheet("font-size: 16pt; font-weight: bold; color: #2c3e50; padding: 5px 0px 15px 0px;")
        layout.addWidget(title)
        
        # Email monitoring table
        self.email_table = self.create_table(
            ["Time", "Subject", "Recipients", "Status", "Violations", "Action"],
            [140, 250, 200, 120, 150, 120]
        )
        layout.addWidget(self.email_table)
        
        self.tab_widget.addTab(tab, "Email Monitoring")
        
    def create_table(self, headers, widths):
        """Create a styled table widget with dynamic column resizing"""
        table = QTableWidget()
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        
        # Set minimum column widths
        for i, width in enumerate(widths):
            table.setColumnWidth(i, width)
        
        # Configure table properties
        table.setAlternatingRowColors(True)
        table.setSelectionBehavior(QTableWidget.SelectRows)
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        table.verticalHeader().setVisible(False)
        
        # Enable dynamic column resizing based on content
        header = table.horizontalHeader()
        from PyQt5.QtWidgets import QHeaderView
        
        # Set resize mode for each column
        for i in range(len(headers)):
            if i == len(headers) - 1:  # Last column stretches to fill space
                header.setSectionResizeMode(i, QHeaderView.Stretch)
            else:
                # Other columns resize to content but respect minimum width
                header.setSectionResizeMode(i, QHeaderView.ResizeToContents)
        
        table.setWordWrap(True)
        table.verticalHeader().setDefaultSectionSize(40)
        
        # Apply styling
        table.setStyleSheet("""
            QTableWidget {
                gridline-color: #dfe4ea;
                background-color: white;
                border: 1px solid #dfe4ea;
                border-radius: 6px;
                font-size: 9pt;
            }
            QTableWidget::item {
                padding: 8px;
                border-bottom: 1px solid #f1f2f6;
            }
            QTableWidget::item:selected {
                background-color: #e3f2fd;
                color: #1976d2;
            }
            QHeaderView::section {
                background: #3d4e5f;
                color: white;
                padding: 12px 8px;
                border: none;
                font-weight: bold;
                font-size: 10pt;
            }
        """)
        
        return table
        
    def create_control_bar(self, layout):
        """Create control button bar"""
        control_frame = QFrame()
        control_frame.setStyleSheet("""
            QFrame {
                background-color: #ecf0f1;
                border-top: 2px solid #bdc3c7;
                padding: 15px;
            }
        """)
        
        control_layout = QHBoxLayout(control_frame)
        
        # Start button
        self.start_btn = QPushButton("▶ START MONITORING")
        self.start_btn.setFixedSize(240, 60)
        self.start_btn.setCursor(Qt.PointingHandCursor)
        self.start_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #2ecc71, stop:1 #27ae60);
                color: white;
                font-size: 14pt;
                font-weight: bold;
                border: none;
                border-radius: 6px;
                padding: 12px 28px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #58d68d, stop:1 #2ecc71);
            }
            QPushButton:pressed {
                background: #1e8449;
            }
            QPushButton:disabled {
                background-color: #bdc3c7;
                color: #7f8c8d;
            }
        """)
        self.start_btn.clicked.connect(self.start_monitoring)
        control_layout.addWidget(self.start_btn)
        
        # Stop button
        self.stop_btn = QPushButton("■ STOP")
        self.stop_btn.setFixedSize(180, 60)
        self.stop_btn.setEnabled(False)
        self.stop_btn.setCursor(Qt.PointingHandCursor)
        self.stop_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #e74c3c, stop:1 #c0392b);
                color: white;
                font-size: 14pt;
                font-weight: bold;
                border: none;
                border-radius: 6px;
                padding: 12px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #ec7063, stop:1 #e74c3c);
            }
            QPushButton:pressed {
                background-color: #a93226;
            }
            QPushButton:disabled {
                background-color: #bdc3c7;
                color: #7f8c8d;
            }
        """)
        self.stop_btn.clicked.connect(self.stop_monitoring)
        control_layout.addWidget(self.stop_btn)
        
        # Clear button
        clear_btn = QPushButton("⟲ CLEAR LOGS")
        clear_btn.setFixedSize(200, 60)
        clear_btn.setCursor(Qt.PointingHandCursor)
        clear_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #95a5a6, stop:1 #7f8c8d);
                color: white;
                font-size: 14pt;
                font-weight: bold;
                border: none;
                border-radius: 6px;
                padding: 12px 28px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #a6b4b5, stop:1 #95a5a6);
            }
            QPushButton:pressed {
                background-color: #4d5d6e;
            }
        """)
        clear_btn.clicked.connect(self.clear_logs)
        control_layout.addWidget(clear_btn)
        
        control_layout.addStretch()
        
        # Export PDF button
        export_pdf_btn = QPushButton("📄 EXPORT PDF")
        export_pdf_btn.setFixedSize(220, 60)
        export_pdf_btn.setCursor(Qt.PointingHandCursor)
        export_pdf_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #f39c12, stop:1 #e67e22);
                color: white;
                font-size: 14pt;
                font-weight: bold;
                border: none;
                border-radius: 6px;
                padding: 12px 28px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #f5b041, stop:1 #f39c12);
            }
            QPushButton:pressed {
                background-color: #ca6f1e;
            }
        """)
        export_pdf_btn.clicked.connect(self.export_pdf_report)
        control_layout.addWidget(export_pdf_btn)
        
        # Export CSV button
        export_csv_btn = QPushButton("📊 EXPORT CSV")
        export_csv_btn.setFixedSize(220, 60)
        export_csv_btn.setCursor(Qt.PointingHandCursor)
        export_csv_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #3498db, stop:1 #2980b9);
                color: white;
                font-size: 14pt;
                font-weight: bold;
                border: none;
                border-radius: 6px;
                padding: 12px 28px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #5dade2, stop:1 #3498db);
            }
            QPushButton:pressed {
                background-color: #2471a3;
            }
        """)
        export_csv_btn.clicked.connect(self.export_csv_report)
        control_layout.addWidget(export_csv_btn)
        
        layout.addWidget(control_frame)
        
    def start_monitoring(self):
        """Start all monitoring threads"""
        self.monitoring_active = True
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.status_indicator.setStyleSheet("color: #2ecc71; font-size: 18pt;")
        self.status_text.setText("System Active")
        
        # Initialize counters to ignore old data
        self.initialize_email_baseline()
        self.initialize_drive_baseline()
        
        # Start real file monitor if available
        if self.file_monitor:
            try:
                self.file_monitor.start()
                self.monitor_update_timer.start(2000)  # Update every 2 seconds
                print("✓ Real file monitoring started")
                monitored_dirs = ", ".join(self.config.monitored_directories)
                self.status_bar.showMessage(f"Monitoring: {monitored_dirs}")
            except Exception as e:
                print(f"✗ Failed to start file monitor: {e}")
                self.status_bar.showMessage(f"Error: {e}")
        
        # Start clipboard monitor if available
        if self.clipboard_monitor:
            try:
                self.clipboard_monitor.start()
                print("✓ Clipboard monitoring started")
            except Exception as e:
                print(f"✗ Failed to start clipboard monitor: {e}")
        
        # Email monitoring is always active (passive monitoring)
        if self.email_monitor:
            print("✓ Email monitoring started")
        
        # Start drive monitor if available
        if self.drive_monitor:
            try:
                self.drive_monitor.start()
                print("✓ USB/External drive monitoring started")
            except Exception as e:
                print(f"✗ Failed to start drive monitor: {e}")
        
        # Behavioral analysis monitoring
        if self.file_monitor and hasattr(self.file_monitor, 'behavioral_analyzer'):
            print("✓ Behavioral analysis system started")
        
        if not self.file_monitor and not self.clipboard_monitor:
            self.status_bar.showMessage("Monitors not available - check configuration")
            
    def stop_monitoring(self):
        """Stop all monitoring"""
        self.monitoring_active = False
        
        # Stop real file monitor if available
        if self.file_monitor:
            try:
                self.monitor_update_timer.stop()
                self.file_monitor.stop()
                print("✓ Real file monitoring stopped")
            except Exception as e:
                print(f"✗ Failed to stop file monitor: {e}")
        
        # Stop clipboard monitor if available
        if self.clipboard_monitor:
            try:
                self.clipboard_monitor.stop()
                print("✓ Clipboard monitoring stopped")
            except Exception as e:
                print(f"✗ Failed to stop clipboard monitor: {e}")
        
        # Stop drive monitor if available
        if self.drive_monitor:
            try:
                self.drive_monitor.stop()
                print("✓ USB/External drive monitoring stopped")
            except Exception as e:
                print(f"✗ Failed to stop drive monitor: {e}")
        
        # Email monitoring stopped
        if self.email_monitor:
            print("✓ Email monitoring stopped")
        
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_indicator.setStyleSheet("color: #e74c3c; font-size: 18pt;")
        self.status_text.setText("System Stopped")
        self.status_bar.showMessage("Monitoring stopped")
        
    def clear_logs(self):
        """Clear all table data"""
        tables = [
            self.overview_table,
            self.classification_table,
            self.monitoring_table,
            self.clipboard_table,
            self.behavioral_table,
            self.policy_table,
            self.drives_table,
            self.email_table
        ]
        
        for table in tables:
            table.setRowCount(0)
        
        # Clear file monitor activity log if available
        if self.file_monitor:
            try:
                self.file_monitor.activity_log.clear()
                self.last_activity_count = 0  # Reset the activity counter
                print("✓ File monitor activity log cleared")
            except Exception as e:
                print(f"Note: Could not clear file monitor log: {e}")
        
        # Clear clipboard monitor activity log if available
        if self.clipboard_monitor:
            try:
                self.clipboard_monitor.activity_log.clear()
                self.last_clipboard_count = 0  # Reset the clipboard counter
                print("✓ Clipboard monitor activity log cleared")
            except Exception as e:
                print(f"Note: Could not clear clipboard monitor log: {e}")
        
        # Clear JSON log files
        import json
        from pathlib import Path
        
        logs_dir = Path(__file__).parent.parent.parent / 'logs'
        
        # Clear email monitoring log file
        email_log_file = logs_dir / 'email_monitoring.json'
        if email_log_file.exists():
            try:
                with open(email_log_file, 'w') as f:
                    json.dump({"emails": []}, f, indent=2)
                print("✓ Email monitoring JSON log cleared")
            except Exception as e:
                print(f"Note: Could not clear email log file: {e}")
        
        # Clear drive monitoring log file
        drive_log_file = logs_dir / 'drive_monitoring.json'
        if drive_log_file.exists():
            try:
                with open(drive_log_file, 'w') as f:
                    json.dump({"drives": []}, f, indent=2)
                print("✓ Drive monitoring JSON log cleared")
            except Exception as e:
                print(f"Note: Could not clear drive log file: {e}")
        
        # Clear behavioral analysis log file
        behavioral_log_file = logs_dir / 'behavioral_analysis.json'
        if behavioral_log_file.exists():
            try:
                with open(behavioral_log_file, 'w') as f:
                    json.dump({"behavioral_events": []}, f, indent=2)
                self.last_behavioral_count = 0  # Reset behavioral counter
                print("✓ Behavioral analysis JSON log cleared")
            except Exception as e:
                print(f"Note: Could not clear behavioral log file: {e}")
        
        # Reset email counter
        self.last_email_count = 0
        print("✓ Email monitor activity log cleared")
            
        self.all_events.clear()
        self.status_bar.showMessage("All logs (including JSON files) cleared successfully")
        print("✓ All logs cleared")
        
    def get_severity_color(self, severity):
        """Get color for severity level - matching reference UI"""
        colors = {
            'CRITICAL': QColor(211, 47, 47),      # Red #d32f2f
            'HIGH': QColor(244, 67, 54),           # Red #f44336
            'MEDIUM': QColor(255, 152, 0),         # Orange #ff9800
            'LOW': QColor(76, 175, 80),            # Green #4caf50
            'BLOCKED': QColor(211, 47, 47),        # Red #d32f2f
            'ALLOWED': QColor(76, 175, 80),        # Green #4caf50
            'QUARANTINED': QColor(255, 152, 0),    # Orange
            'ALERT': QColor(255, 152, 0),          # Orange
            'MONITORED': QColor(158, 158, 158),    # Gray
            'Complete': QColor(33, 33, 33),        # Dark gray
            'LOGGED': QColor(33, 33, 33),          # Dark gray
            'Active': QColor(33, 33, 33)           # Dark gray
        }
        return colors.get(severity, QColor(33, 33, 33))
        
    def update_table(self, table_name, row_data):
        """Update table with new data (thread-safe)"""
        # Get the appropriate table
        tables = {
            'overview': self.overview_table,
            'classification': self.classification_table,
            'monitoring': self.monitoring_table,
            'clipboard': self.clipboard_table,
            'behavioral': self.behavioral_table,
            'policy': self.policy_table,
            'drives': self.drives_table,
            'email': self.email_table
        }
        
        table = tables.get(table_name)
        if not table:
            return
            
        # Insert new row at top
        table.insertRow(0)
        
        # Populate cells
        for col, data in enumerate(row_data):
            item = QTableWidgetItem(str(data))
            
            # Make text bold for severity and status columns
            font = item.font()
            
            # Overview tab: Time, Type, Severity, Description, Status
            if table_name == 'overview':
                if col == 2:  # Severity column - BOLD and colored
                    font.setBold(True)
                    item.setFont(font)
                    item.setForeground(self.get_severity_color(str(data)))
                elif col == 4:  # Status column - BOLD and colored
                    font.setBold(True)
                    item.setFont(font)
                    item.setForeground(self.get_severity_color(str(data)))
                elif col == 3:  # Description - check for colored email/text
                    # Color code emails and actions in description
                    desc = str(data)
                    if 'BLOCKED' in desc.upper():
                        # Make BLOCKED text red
                        pass  # Will be handled by rich text in future
            # Classification tab
            elif table_name == 'classification' and col in [3, 4]:
                font.setBold(True)
                item.setFont(font)
                item.setForeground(self.get_severity_color(str(data)))
            # Monitoring tab
            elif table_name == 'monitoring':
                if col == 2:  # Severity
                    font.setBold(True)
                    item.setFont(font)
                    item.setForeground(self.get_severity_color(str(data)))
                elif col == 5:  # Status
                    font.setBold(True)
                    item.setFont(font)
                    item.setForeground(self.get_severity_color(str(data)))
            # Clipboard tab
            elif table_name == 'clipboard':
                if col == 3:  # Severity column
                    font.setBold(True)
                    item.setFont(font)
                    item.setForeground(self.get_severity_color(str(data)))
                elif col == 4:  # Action column
                    font.setBold(True)
                    item.setFont(font)
                    item.setForeground(self.get_severity_color(str(data)))
            # Behavioral tab
            elif table_name == 'behavioral' and col == 3:
                risk_val = str(data).rstrip('%')
                try:
                    severity = 'HIGH' if int(risk_val) > 70 else 'MEDIUM' if int(risk_val) > 40 else 'LOW'
                    font.setBold(True)
                    item.setFont(font)
                    item.setForeground(self.get_severity_color(severity))
                except:
                    pass
            # Policy tab
            elif table_name == 'policy' and col == 4:
                font.setBold(True)
                item.setFont(font)
                item.setForeground(self.get_severity_color(str(data)))
            # Drives tab
            elif table_name == 'drives' and col == 5:
                font.setBold(True)
                item.setFont(font)
                if 'BLOCKED' in str(data):
                    item.setForeground(self.get_severity_color('BLOCKED'))
                elif 'ALLOWED' in str(data):
                    item.setForeground(self.get_severity_color('ALLOWED'))
                elif 'QUARANTINED' in str(data):
                    item.setForeground(self.get_severity_color('QUARANTINED'))
            # Email tab
            elif table_name == 'email':
                if col == 3:  # Status column
                    font.setBold(True)
                    item.setFont(font)
                    item.setForeground(self.get_severity_color(str(data)))
                elif col == 5:  # Action column
                    font.setBold(True)
                    item.setFont(font)
                    item.setForeground(self.get_severity_color(str(data)))
                elif col == 4:  # Violations column - color based on content
                    if str(data) != 'None':
                        item.setForeground(QColor(220, 53, 69))  # Red for violations
                    
            table.setItem(0, col, item)
            
        # Limit table size to 100 rows
        if table.rowCount() > 100:
            table.removeRow(100)
            
        # Store event for reporting
        self.all_events.append({
            'timestamp': row_data[0],
            'category': table_name,
            'data': row_data
        })
    
    def update_monitoring_data(self):
        """Update all monitoring data - called by timer"""
        if self.monitoring_active:
            self.update_file_monitor_data()
            self.update_clipboard_data()
            self.update_behavioral_data()
            self.update_email_data()
            self.update_drive_data()
    
    def update_file_monitor_data(self):
        """Update monitoring tab with real file monitor data"""
        if not self.file_monitor or not self.monitoring_active:
            return
            
        try:
            # Get recent activities from file monitor
            activities = self.file_monitor.get_recent_activities()
            
            # Debug output
            if len(activities) > 0:
                print(f"[DEBUG] Total activities in log: {len(activities)}, Last processed: {self.last_activity_count}")
            
            # Only process new activities (not already displayed)
            total_activities = len(activities)
            if total_activities <= self.last_activity_count:
                return  # No new activities
            
            # Get only the new activities since last update
            new_activities = activities[self.last_activity_count:]
            
            # Update monitoring table with new data only
            for activity in new_activities:
                timestamp = activity.get('timestamp', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
                timestamp = self.format_timestamp(timestamp)  # Convert to HH:MM:SS dd-mm-yyyy
                file_name = os.path.basename(activity.get('file_name', 'Unknown'))
                change_type = activity.get('change_type', 'modified').upper()
                
                # Map operation types to user-friendly names
                operation_map = {
                    'CREATED': 'CREATE',
                    'MODIFIED': 'MODIFY',
                    'RENAMED': 'RENAME',
                    'MOVED': 'MOVE',
                    'DELETED': 'DELETE'
                }
                operation = operation_map.get(change_type, change_type)
                
                sensitive = activity.get('sensitive_data_detected', False)
                patterns = activity.get('sensitive_data', {})
                
                # Determine status and action
                if sensitive:
                    status = "BLOCKED"
                    severity = "HIGH"
                else:
                    status = "ALLOWED"
                    severity = "LOW"
                
                # Construct row data for monitoring tab
                row_data = [
                    timestamp,
                    "system",  # User (can be enhanced)
                    file_name,
                    operation,  # Using friendly operation name
                    "file_monitor.py",  # Process
                    status
                ]
                
                # Update table via signal
                self.signal_emitter.update_signal.emit('monitoring', row_data)
                
                # Also add to overview with more details
                overview_row = [
                    timestamp,
                    "File Event",
                    severity,
                    f"{file_name} - {operation}",
                    status
                ]
                self.signal_emitter.update_signal.emit('overview', overview_row)
            
            # Update the counter
            self.last_activity_count = total_activities
                
        except Exception as e:
            print(f"Error updating file monitor data: {e}")
            import traceback
            traceback.print_exc()
    
    def update_clipboard_data(self):
        """Update clipboard tab with clipboard monitoring data"""
        if not self.clipboard_monitor or not self.monitoring_active:
            return
        
        try:
            # Get clipboard activities
            activities = self.clipboard_monitor.get_recent_activities()
            
            # Only process new activities
            total_activities = len(activities)
            if total_activities <= self.last_clipboard_count:
                return  # No new activities
            
            # Get only new activities
            new_activities = activities[self.last_clipboard_count:]
            
            for activity in new_activities:
                timestamp = activity.get('timestamp', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
                timestamp = self.format_timestamp(timestamp)  # Convert to HH:MM:SS dd-mm-yyyy
                patterns = activity.get('patterns_detected', {})
                action = activity.get('action', 'ALERT')
                content_preview = activity.get('content_preview', '')
                
                # Determine severity
                severity = "CRITICAL" if action == "BLOCKED" else "HIGH"
                pattern_types = ', '.join(patterns.keys()) if patterns else 'Unknown'
                
                # Add to clipboard tab
                clipboard_row = [
                    timestamp,
                    content_preview[:50] + '...' if len(content_preview) > 50 else content_preview,
                    pattern_types,
                    severity,
                    action
                ]
                self.signal_emitter.update_signal.emit('clipboard', clipboard_row)
                
                # Also add to dashboard overview
                overview_row = [
                    timestamp,
                    "Clipboard",
                    severity,
                    f"{pattern_types} detected in clipboard",
                    action
                ]
                self.signal_emitter.update_signal.emit('overview', overview_row)
            
            # Update counter
            self.last_clipboard_count = total_activities
                
        except Exception as e:
            print(f"Error updating clipboard data: {e}")
            import traceback
            traceback.print_exc()
    
    def update_behavioral_data(self):
        """Update behavioral analysis tab with detected anomalies"""
        try:
            # First, try to read from JSON log file (for simulations)
            behavioral_log_file = Path(__file__).parent.parent.parent / 'logs' / 'behavioral_analysis.json'
            
            if behavioral_log_file.exists():
                with open(behavioral_log_file, 'r') as f:
                    data = json.load(f)
                
                events = data.get('behavioral_events', [])
                
                # Track processed events
                if not hasattr(self, 'last_behavioral_count'):
                    self.last_behavioral_count = 0
                
                total_events = len(events)
                if total_events > self.last_behavioral_count:
                    # Process new events
                    new_events = events[self.last_behavioral_count:]
                    
                    print(f"✓ Loading {len(new_events)} new behavioral events from log file")
                    
                    for event in new_events:
                        timestamp = event.get('timestamp', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
                        timestamp = self.format_timestamp(timestamp)  # Convert to HH:MM:SS dd-mm-yyyy
                        user = event.get('user', 'unknown')
                        activity = event.get('activity', 'Unknown activity')
                        risk_score = event.get('risk_score', '0')
                        anomaly_type = event.get('anomaly_type', 'Unknown')
                        severity = event.get('severity', 'MEDIUM')
                        
                        # Determine action based on severity
                        if severity == 'CRITICAL':
                            action = 'BLOCKED'
                        elif severity == 'HIGH':
                            action = 'ALERT'
                        else:
                            action = 'LOGGED'
                        
                        print(f"  → {severity}: {user} - {anomaly_type} [{action}]")
                        
                        # Add to behavioral table
                        behavioral_row = [
                            timestamp,
                            user,
                            activity,
                            f"{risk_score}%",
                            anomaly_type,
                            severity,
                            action
                        ]
                        self.signal_emitter.update_signal.emit('behavioral', behavioral_row)
                        
                        # Also add high severity anomalies to dashboard overview
                        if severity in ['HIGH', 'CRITICAL']:
                            overview_row = [
                                timestamp,
                                "Behavioral",
                                severity,
                                f"{anomaly_type}: {activity}",
                                action  # Show BLOCKED or ALERT
                            ]
                            self.signal_emitter.update_signal.emit('overview', overview_row)
                    
                    # Update counter
                    self.last_behavioral_count = total_events
                    return
            
            # If no log file, fall back to file monitor's behavioral analyzer
            if not self.file_monitor or not self.monitoring_active:
                return
            
            # Get behavioral anomalies from file monitor
            anomalies = self.file_monitor.get_behavioral_anomalies(limit=50)
            
            if not anomalies:
                return
            
            # Track processed anomalies to avoid duplicates
            if not hasattr(self, 'last_anomaly_count'):
                self.last_anomaly_count = 0
            
            total_anomalies = len(anomalies)
            if total_anomalies <= self.last_anomaly_count:
                return
            
            # Process new anomalies
            new_anomalies = anomalies[self.last_anomaly_count:]
            
            for anomaly in new_anomalies:
                timestamp = anomaly.get('timestamp', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
                timestamp = self.format_timestamp(timestamp)  # Convert to HH:MM:SS dd-mm-yyyy
                pattern_type = anomaly.get('pattern_type', 'unknown')
                severity = anomaly.get('severity', 'MEDIUM')
                description = anomaly.get('description', 'Anomaly detected')
                evidence = anomaly.get('evidence', {})
                user = evidence.get('user', 'system')
                
                # Print behavioral alert to terminal (like file/clipboard monitoring)
                print(f"⚠️  Behavioral alert: {description}")
                
                # Get user risk score
                risk_score, risk_level = self.file_monitor.get_user_risk_score(user)
                
                # Create friendly activity description
                activity_desc = self._format_behavioral_activity(pattern_type, evidence)
                
                # Add to behavioral table
                behavioral_row = [
                    timestamp,
                    user,
                    activity_desc,
                    f"{risk_score}%",
                    pattern_type.replace('_', ' ').title(),
                    severity
                ]
                self.signal_emitter.update_signal.emit('behavioral', behavioral_row)
                
                # Also add high severity anomalies to dashboard overview
                if severity in ['HIGH', 'CRITICAL']:
                    overview_row = [
                        timestamp,
                        "Behavioral",
                        severity,
                        description,
                        "DETECTED"
                    ]
                    self.signal_emitter.update_signal.emit('overview', overview_row)
            
            # Update counter
            self.last_anomaly_count = total_anomalies
                
        except Exception as e:
            print(f"Error updating behavioral data: {e}")
            import traceback
            traceback.print_exc()
    
    def initialize_email_baseline(self):
        """Set email baseline to current count - only show NEW emails after this point"""
        try:
            monitoring_file = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 
                                          'logs', 'email_monitoring.json')
            
            if os.path.exists(monitoring_file):
                import json
                with open(monitoring_file, 'r') as f:
                    data = json.load(f)
                emails = data.get('emails', [])
                self.last_email_count = len(emails)
                print(f"  → Ignoring {self.last_email_count} previous email logs")
            else:
                self.last_email_count = 0
        except Exception as e:
            print(f"Note: Could not initialize email baseline: {e}")
            self.last_email_count = 0
    
    def initialize_drive_baseline(self):
        """Set drive baseline to current count - only show NEW drive events after this point"""
        try:
            # Check simulation log first
            simulation_log = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 
                                         'logs', 'drive_monitoring.json')
            
            if os.path.exists(simulation_log):
                import json
                with open(simulation_log, 'r') as f:
                    data = json.load(f)
                transfers = data.get('transfers', [])
                self.last_drive_count = len(transfers)
                print(f"  → Ignoring {self.last_drive_count} previous drive events")
                return
            
            # If no simulation log, check real drive monitor
            if self.drive_monitor:
                transfers = self.drive_monitor.get_transfer_history()
                self.last_drive_count = len(transfers)
                print(f"  → Ignoring {self.last_drive_count} previous drive events")
            else:
                self.last_drive_count = 0
        except Exception as e:
            print(f"Note: Could not initialize drive baseline: {e}")
            self.last_drive_count = 0
        
        # Clear the drives table to show only fresh events
        try:
            self.drives_table.setRowCount(0)
            print("  → Cleared old drive events from display")
        except Exception as e:
            print(f"Note: Could not clear drives table: {e}")
    
    def _format_behavioral_activity(self, pattern_type, evidence):
        """Format behavioral pattern into readable description"""
        if pattern_type == 'rapid_file_access':
            count = evidence.get('file_count', 0)
            return f"Rapid access: {count} files"
        elif pattern_type == 'mass_file_operations':
            count = evidence.get('total_operations', 0)
            return f"Mass operations: {count} files"
        elif pattern_type == 'consecutive_deletes':
            count = evidence.get('delete_count', 0)
            return f"Bulk deletion: {count} files"
        elif pattern_type == 'excessive_sensitive_access':
            count = evidence.get('sensitive_count', 0)
            return f"Sensitive files: {count} accessed"
        elif pattern_type == 'unusual_hour_access':
            hour = evidence.get('hour', 0)
            return f"Off-hours access at {hour}:00"
        elif pattern_type == 'directory_enumeration':
            count = evidence.get('directory_count', 0)
            return f"Directory scan: {count} folders"
        elif pattern_type == 'excessive_clipboard_usage':
            count = evidence.get('copy_count', 0)
            return f"Clipboard: {count} copies"
        else:
            return pattern_type.replace('_', ' ').title()
    
    def update_email_data(self):
        """Update email monitoring tab with detected email violations"""
        if not self.email_monitor or not self.monitoring_active:
            return
        
        try:
            # Read email monitoring data from file (shared between test script and dashboard)
            monitoring_file = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 
                                          'logs', 'email_monitoring.json')
            
            if not os.path.exists(monitoring_file):
                # No monitoring data available yet
                return
            
            # Load email monitoring data
            import json
            with open(monitoring_file, 'r') as f:
                data = json.load(f)
            
            emails = data.get('emails', [])
            
            # Only process new emails
            total_emails = len(emails)
            if total_emails <= self.last_email_count:
                return
            
            new_emails = emails[self.last_email_count:]
            
            for email_data in new_emails:
                timestamp = email_data.get('timestamp')
                timestamp = self.format_timestamp(timestamp)  # Convert to HH:MM:SS dd-mm-yyyy
                subject = email_data.get('subject')
                recipients = email_data.get('recipients')
                status = email_data.get('status')
                violations = email_data.get('violations')
                action = email_data.get('action')
                
                # Determine severity
                severity = "CRITICAL" if status == "BLOCKED" else "LOW"
                
                # Add to email table
                email_row = [
                    timestamp,
                    subject,
                    recipients,
                    status,
                    violations,
                    action
                ]
                self.signal_emitter.update_signal.emit('email', email_row)
                
                # Add to dashboard overview
                overview_row = [
                    timestamp,
                    "Email",
                    severity,
                    f"{subject} - {violations}",
                    action
                ]
                self.signal_emitter.update_signal.emit('overview', overview_row)
            
            # Update counter
            self.last_email_count = total_emails
            
        except Exception as e:
            print(f"Error updating email data: {e}")
            import traceback
            traceback.print_exc()
    
    def update_drive_data(self):
        """Update external drives monitoring tab with drive events"""
        if not self.monitoring_active:
            return
        
        try:
            # First, try to read from shared simulation log file (for testing)
            simulation_log = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 
                                         'logs', 'drive_monitoring.json')
            
            if os.path.exists(simulation_log):
                # Read simulation data
                import json
                with open(simulation_log, 'r') as f:
                    data = json.load(f)
                
                transfers = data.get('transfers', [])
                
                # Only process new transfers
                total_transfers = len(transfers)
                if total_transfers <= self.last_drive_count:
                    return
                
                new_transfers = transfers[self.last_drive_count:]
                
                for transfer in new_transfers:
                    timestamp = transfer.get('timestamp', datetime.now().isoformat())
                    timestamp = self.format_timestamp(timestamp)  # Convert to HH:MM:SS dd-mm-yyyy
                    drive_letter = transfer.get('drive_letter', 'Unknown')
                    file_path = os.path.basename(transfer.get('file_path', 'Unknown'))
                    file_size = self._format_drive_size(transfer.get('file_size', 0))
                    operation = transfer.get('operation', 'unknown').upper()
                    status = transfer.get('status', 'unknown').upper()
                    sensitive = transfer.get('sensitive_data_found', False)
                    
                    # Determine status text with icon
                    if status == 'BLOCKED':
                        status_text = "🚫 BLOCKED"
                        severity = "CRITICAL"
                    elif status == 'QUARANTINED':
                        status_text = "🔒 QUARANTINED"
                        severity = "HIGH"
                    elif status == 'ALLOWED':
                        status_text = "✅ ALLOWED"
                        severity = "LOW"
                    else:
                        status_text = status
                        severity = "MEDIUM"
                    
                    # Format file transfer info
                    transfer_info = f"{operation}: {file_path}"
                    if sensitive:
                        transfer_info += " ⚠️ SENSITIVE"
                    
                    # Add to drives table
                    drive_row = [
                        timestamp,
                        drive_letter,
                        transfer.get('policy_applied', 'Monitoring'),
                        transfer_info,
                        file_size,
                        status_text
                    ]
                    self.signal_emitter.update_signal.emit('drives', drive_row)
                    
                    # Add critical/blocked transfers to dashboard overview
                    if status in ['BLOCKED', 'QUARANTINED']:
                        overview_row = [
                            timestamp,
                            "USB Drive",
                            severity,
                            f"Drive {drive_letter}: {transfer_info}",
                            status_text
                        ]
                        self.signal_emitter.update_signal.emit('overview', overview_row)
                
                # Update counter
                self.last_drive_count = total_transfers
                return
            
            # If no simulation log, try real drive monitor
            if not self.drive_monitor:
                return
            
            # Get transfer history from drive monitor
            transfers = self.drive_monitor.get_transfer_history()
            
            # Only process new transfers
            total_transfers = len(transfers)
            if total_transfers <= self.last_drive_count:
                return
            
            new_transfers = transfers[self.last_drive_count:]
            
            for transfer in new_transfers:
                timestamp = transfer.get('timestamp', datetime.now().isoformat())
                timestamp = self.format_timestamp(timestamp)  # Convert to HH:MM:SS dd-mm-yyyy
                drive_letter = transfer.get('drive_letter', 'Unknown')
                file_path = os.path.basename(transfer.get('file_path', 'Unknown'))
                file_size = self._format_drive_size(transfer.get('file_size', 0))
                operation = transfer.get('operation', 'unknown').upper()
                status = transfer.get('status', 'unknown').upper()
                sensitive = transfer.get('sensitive_data_found', False)
                
                # Determine status text with icon
                if status == 'BLOCKED':
                    status_text = "🚫 BLOCKED"
                    severity = "CRITICAL"
                elif status == 'QUARANTINED':
                    status_text = "🔒 QUARANTINED"
                    severity = "HIGH"
                elif status == 'ALLOWED':
                    status_text = "✅ ALLOWED"
                    severity = "LOW"
                else:
                    status_text = status
                    severity = "MEDIUM"
                
                # Format file transfer info
                transfer_info = f"{operation}: {file_path}"
                if sensitive:
                    transfer_info += " ⚠️ SENSITIVE"
                
                # Add to drives table
                drive_row = [
                    timestamp,
                    drive_letter,
                    transfer.get('policy_applied', 'Monitoring'),
                    transfer_info,
                    file_size,
                    status_text
                ]
                self.signal_emitter.update_signal.emit('drives', drive_row)
                
                # Add critical/blocked transfers to dashboard overview
                if status in ['BLOCKED', 'QUARANTINED']:
                    overview_row = [
                        timestamp,
                        "USB Drive",
                        severity,
                        f"Drive {drive_letter}: {transfer_info}",
                        status_text
                    ]
                    self.signal_emitter.update_signal.emit('overview', overview_row)
            
            # Update counter
            self.last_drive_count = total_transfers
            
        except Exception as e:
            print(f"Error updating drive data: {e}")
            import traceback
            traceback.print_exc()
    
    def _format_drive_size(self, bytes_size):
        """Format bytes to human-readable size"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_size < 1024.0:
                return f"{bytes_size:.1f} {unit}"
            bytes_size /= 1024.0
        return f"{bytes_size:.1f} PB"
        
    # ==================== REAL MONITORING ONLY ====================
    # All simulation methods removed - dashboard shows only real file monitoring data
                
    # ==================== EXPORT METHODS ====================
    
    def export_pdf_report(self):
        """Generate comprehensive PDF report with all monitoring data"""
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            reports_dir = os.path.join(os.getcwd(), "reports")
            os.makedirs(reports_dir, exist_ok=True)
            filename = os.path.join(reports_dir, f"SecureVault_DLP_Report_{timestamp}.pdf")
            
            doc = SimpleDocTemplate(filename, pagesize=letter,
                                   rightMargin=0.5*inch, leftMargin=0.5*inch,
                                   topMargin=0.75*inch, bottomMargin=0.75*inch)
            
            story = []
            styles = getSampleStyleSheet()
            
            # Title
            title = Paragraph("<b>SecureVault DLP System</b><br/>Comprehensive Security Report", styles['Title'])
            story.append(title)
            story.append(Spacer(1, 0.2*inch))
            
            # Report metadata
            gen_time = self.format_timestamp(datetime.now())
            metadata = Paragraph(f"<b>Generated:</b> {gen_time}", styles['Normal'])
            story.append(metadata)
            story.append(Spacer(1, 0.3*inch))
            
            # Helper function to create section
            def add_section(title_text, table_widget):
                story.append(Paragraph(f"<b>{title_text}</b>", styles['Heading1']))
                story.append(Spacer(1, 0.1*inch))
                
                if table_widget.rowCount() == 0:
                    story.append(Paragraph("<i>No data available</i>", styles['Normal']))
                    story.append(Spacer(1, 0.2*inch))
                    return
                
                # Extract table data
                headers = []
                for col in range(table_widget.columnCount()):
                    headers.append(table_widget.horizontalHeaderItem(col).text())
                
                table_data = [headers]
                row_count = min(table_widget.rowCount(), 50)  # Limit to 50 rows per section
                
                for row in range(row_count):
                    row_data = []
                    for col in range(table_widget.columnCount()):
                        item = table_widget.item(row, col)
                        text = item.text() if item else ""
                        # Truncate long text
                        if len(text) > 50:
                            text = text[:47] + "..."
                        row_data.append(text)
                    table_data.append(row_data)
                
                # Calculate column widths dynamically
                num_cols = len(headers)
                col_width = 6.5 * inch / num_cols
                col_widths = [col_width] * num_cols
                
                # Create table
                pdf_table = Table(table_data, colWidths=col_widths)
                pdf_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#34495e')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 9),
                    ('FONTSIZE', (0, 1), (-1, -1), 7),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 6),
                    ('TOPPADDING', (0, 0), (-1, 0), 6),
                    ('BOTTOMPADDING', (0, 1), (-1, -1), 3),
                    ('TOPPADDING', (0, 1), (-1, -1), 3),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')])
                ]))
                story.append(pdf_table)
                
                if table_widget.rowCount() > 50:
                    story.append(Spacer(1, 0.05*inch))
                    story.append(Paragraph(f"<i>Showing 50 of {table_widget.rowCount()} total entries</i>", 
                                         styles['Normal']))
                
                story.append(Spacer(1, 0.25*inch))
            
            # Add all sections
            add_section("📊 Dashboard Overview", self.overview_table)
            add_section("📁 File Monitoring Events", self.monitoring_table)
            add_section("📧 Email Monitoring", self.email_table)
            add_section("💾 External Drives & USB Activity", self.drives_table)
            add_section("📋 Clipboard Monitoring", self.clipboard_table)
            add_section("🧠 Behavioral Analysis", self.behavioral_table)
            
            # Build PDF
            doc.build(story)
            
            # Show success dialog with open button
            msg = QMessageBox()
            msg.setIcon(QMessageBox.Information)
            msg.setWindowTitle("PDF Export Successful")
            msg.setText(f"PDF report exported successfully!\n\n"
                       f"Location: {filename}\n"
                       f"Includes: Overview, Files, Email, Drives, Clipboard, Behavioral")
            
            open_btn = msg.addButton("📂 Open Report", QMessageBox.AcceptRole)
            msg.addButton(QMessageBox.Ok)
            
            msg.exec_()
            
            if msg.clickedButton() == open_btn:
                if sys.platform == 'win32':
                    os.startfile(filename)
                elif sys.platform == 'darwin':
                    subprocess.call(['open', filename])
                else:
                    subprocess.call(['xdg-open', filename])
            
            self.status_bar.showMessage(f"PDF report exported: {filename}")
            
        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to export PDF:\n{str(e)}")
            print(f"PDF export error: {e}")
            import traceback
            traceback.print_exc()
            
    def export_csv_report(self):
        """Export comprehensive data to CSV file with all monitoring sections"""
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            reports_dir = os.path.join(os.getcwd(), "reports")
            os.makedirs(reports_dir, exist_ok=True)
            filename = os.path.join(reports_dir, f"SecureVault_DLP_Report_{timestamp}.csv")
            
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                
                # Header
                writer.writerow(['SecureVault DLP System - Comprehensive Security Report'])
                gen_time = self.format_timestamp(datetime.now())
                writer.writerow([f'Generated: {gen_time}'])
                writer.writerow([])
                
                # Helper function to export a table section
                def export_table(section_name, table_widget):
                    writer.writerow([f'=== {section_name} ==='])
                    
                    if table_widget.rowCount() == 0:
                        writer.writerow(['No data available'])
                        writer.writerow([])
                        return
                    
                    # Headers
                    headers = []
                    for col in range(table_widget.columnCount()):
                        headers.append(table_widget.horizontalHeaderItem(col).text())
                    writer.writerow(headers)
                    
                    # Data rows
                    for row in range(table_widget.rowCount()):
                        row_data = []
                        for col in range(table_widget.columnCount()):
                            item = table_widget.item(row, col)
                            text = item.text() if item else ""
                            row_data.append(text)
                        writer.writerow(row_data)
                    
                    writer.writerow([f'Total Entries: {table_widget.rowCount()}'])
                    writer.writerow([])
                
                # Export all sections
                export_table('DASHBOARD OVERVIEW', self.overview_table)
                export_table('FILE MONITORING EVENTS', self.monitoring_table)
                export_table('EMAIL MONITORING', self.email_table)
                export_table('EXTERNAL DRIVES & USB ACTIVITY', self.drives_table)
                export_table('CLIPBOARD MONITORING', self.clipboard_table)
                export_table('BEHAVIORAL ANALYSIS', self.behavioral_table)
            
            # Show success dialog
            msg = QMessageBox()
            msg.setIcon(QMessageBox.Information)
            msg.setWindowTitle("CSV Export Successful")
            msg.setText(f"CSV report exported successfully!\n\n"
                       f"Location: {filename}\n"
                       f"Includes: Overview, Files, Email, Drives, Clipboard, Behavioral")
            
            open_btn = msg.addButton("📂 Open Report", QMessageBox.AcceptRole)
            msg.addButton(QMessageBox.Ok)
            
            msg.exec_()
            
            if msg.clickedButton() == open_btn:
                if sys.platform == 'win32':
                    os.startfile(filename)
                elif sys.platform == 'darwin':
                    subprocess.call(['open', filename])
                else:
                    subprocess.call(['xdg-open', filename])
            
            self.status_bar.showMessage(f"CSV report exported: {filename}")
            
        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to export CSV:\n{str(e)}")
            print(f"CSV export error: {e}")
            import traceback
            traceback.print_exc()
    
    def open_pattern_settings(self):
        """Open the pattern settings dialog"""
        if not self.file_monitor and not self.clipboard_monitor:
            QMessageBox.warning(
                self, "Monitors Not Available",
                "File and clipboard monitors are not initialized. "
                "Cannot configure patterns."
            )
            return
        
        dialog = PatternSettingsDialog(
            self.file_monitor, 
            self.clipboard_monitor, 
            self
        )
        dialog.exec_()


def main():
    """Main entry point"""
    app = QApplication(sys.argv)
    
    # Set application-wide font
    font = QFont("Segoe UI", 9)
    app.setFont(font)
    
    dashboard = ModernDashboard()
    dashboard.show()
    
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
