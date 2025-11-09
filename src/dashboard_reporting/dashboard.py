"""
Main dashboard GUI for SecureVault
"""

import sys
from datetime import datetime
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTabWidget, QTableWidget, QTableWidgetItem, QPushButton,
    QLabel, QStatusBar, QComboBox, QFileDialog, QMessageBox
)
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QPalette
from src.utils.logger import get_logger
from src.behavioral_analysis.risk_scorer import RiskScorer
from src.dashboard_reporting.reporting import ReportGenerator
from src.file_monitoring.file_monitor import FileMonitor

class Dashboard(QMainWindow):
    def __init__(self, config, file_monitor=None):
        super().__init__()
        self.config = config
        self.logger = get_logger(__name__)
        self.risk_scorer = RiskScorer(config)
        self.report_generator = ReportGenerator(config)
        self.file_monitor = file_monitor if file_monitor else FileMonitor(config)  # Use provided file_monitor or create a new one
        self.setWindowTitle("SecureVault DLP Dashboard")
        self.setMinimumSize(1200, 800)
        
        # Initialize UI
        self._init_ui()
        
        # Setup update timer
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self._update_dashboard)
        self.update_timer.start(5000)  # Update every 5 seconds

    def _init_ui(self):
        """Initialize the user interface"""
        # Create central widget and main layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        
        # Create status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("System Status: Active")
        
        # Create tab widget
        self.tab_widget = QTabWidget()
        main_layout.addWidget(self.tab_widget)
        
        # Initialize tabs
        self._init_dashboard_tab()
        self._init_alerts_tab()
        self._init_risk_tab()
        self._init_settings_tab()
        self._init_file_activities_tab()

    def _init_dashboard_tab(self):
        """Initialize the main dashboard tab"""
        dashboard_widget = QWidget()
        layout = QVBoxLayout(dashboard_widget)
        
        # Title label
        title_label = QLabel("SecureVault DLP Dashboard")
        title_label.setStyleSheet("font-size: 18px; font-weight: bold; color: #2c3e50;")
        layout.addWidget(title_label)
        
        # System status section
        status_layout = QHBoxLayout()
        self.status_label = QLabel("System Status: Active")
        self.status_label.setStyleSheet("font-size: 14px; font-weight: bold;")
        status_layout.addWidget(self.status_label)
        
        # Refresh button
        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self._update_dashboard)
        status_layout.addWidget(refresh_btn)
        
        # Status indicator (green dot for active)
        status_indicator = QLabel("●")
        status_indicator.setStyleSheet("color: green; font-size: 16px;")
        status_layout.addWidget(status_indicator)
        
        layout.addLayout(status_layout)
        
        # Recent activity table
        self.activity_table = QTableWidget()
        self.activity_table.setColumnCount(5)
        self.activity_table.setHorizontalHeaderLabels([
            "Time", "Type", "Severity", "Description", "Status"
        ])
        # Adjust column widths for better readability
        self.activity_table.setColumnWidth(0, 150)  # Time
        self.activity_table.setColumnWidth(1, 100)  # Type
        self.activity_table.setColumnWidth(2, 100)  # Severity
        self.activity_table.setColumnWidth(3, 400)  # Description
        self.activity_table.setColumnWidth(4, 100)  # Status
        layout.addWidget(self.activity_table)
        
        self.tab_widget.addTab(dashboard_widget, "Dashboard")

    def _init_alerts_tab(self):
        """Initialize the alerts tab"""
        alerts_widget = QWidget()
        layout = QVBoxLayout(alerts_widget)
        
        # Alerts table
        self.alerts_table = QTableWidget()
        self.alerts_table.setColumnCount(5)
        self.alerts_table.setHorizontalHeaderLabels([
            "Time", "Type", "Severity", "Description", "Status"
        ])
        self.alerts_table.setEditTriggers(QTableWidget.NoEditTriggers)  # Make the table read-only
        # Adjust column widths for better readability
        self.alerts_table.setColumnWidth(0, 150)  # Time
        self.alerts_table.setColumnWidth(1, 100)  # Type
        self.alerts_table.setColumnWidth(2, 100)  # Severity
        self.alerts_table.setColumnWidth(3, 400)  # Description
        self.alerts_table.setColumnWidth(4, 100)  # Status
        layout.addWidget(self.alerts_table)
        
        # Alert actions
        actions_layout = QHBoxLayout()
        acknowledge_btn = QPushButton("Acknowledge Selected")
        acknowledge_btn.clicked.connect(self._acknowledge_alert)
        clear_btn = QPushButton("Clear Selected")
        clear_btn.clicked.connect(self._clear_alert)
        actions_layout.addWidget(acknowledge_btn)
        actions_layout.addWidget(clear_btn)
        layout.addLayout(actions_layout)
        
        self.tab_widget.addTab(alerts_widget, "Alerts")

    def _init_risk_tab(self):
        """Initialize the risk assessment tab"""
        risk_widget = QWidget()
        layout = QVBoxLayout(risk_widget)
        
        # Risk score display
        risk_score_layout = QHBoxLayout()
        self.risk_score_label = QLabel("Current Risk Score: 0.0")
        self.risk_score_label.setStyleSheet("font-size: 16px; font-weight: bold;")
        risk_score_layout.addWidget(self.risk_score_label)
        
        # Risk trend
        self.risk_trend_label = QLabel("Risk Trend: Stable")
        self.risk_trend_label.setStyleSheet("font-size: 14px;")
        risk_score_layout.addWidget(self.risk_trend_label)
        layout.addLayout(risk_score_layout)
        
        # Risk categories table
        self.risk_table = QTableWidget()
        self.risk_table.setColumnCount(3)
        self.risk_table.setHorizontalHeaderLabels([
            "Category", "Score", "Status"
        ])
        layout.addWidget(self.risk_table)
        
        # Recommendations
        self.recommendations_label = QLabel("Recommendations:")
        self.recommendations_label.setStyleSheet("font-size: 14px; font-weight: bold;")
        layout.addWidget(self.recommendations_label)
        
        self.recommendations_text = QLabel()
        self.recommendations_text.setWordWrap(True)
        layout.addWidget(self.recommendations_text)
        
        # Report generation
        report_layout = QHBoxLayout()
        self.report_format = QComboBox()
        self.report_format.addItems(["PDF", "CSV"])
        generate_btn = QPushButton("Generate Report")
        generate_btn.clicked.connect(self._generate_report)
        report_layout.addWidget(self.report_format)
        report_layout.addWidget(generate_btn)
        layout.addLayout(report_layout)
        
        self.tab_widget.addTab(risk_widget, "Risk Assessment")

    def _init_settings_tab(self):
        """Initialize the settings tab"""
        settings_widget = QWidget()
        layout = QVBoxLayout(settings_widget)
        
        # TODO: Add settings controls
        settings_label = QLabel("Settings")
        settings_label.setStyleSheet("font-size: 14px; font-weight: bold;")
        layout.addWidget(settings_label)
        
        self.tab_widget.addTab(settings_widget, "Settings")

    def _init_file_activities_tab(self):
        """Initialize the file activities tab"""
        file_activities_widget = QWidget()
        layout = QVBoxLayout(file_activities_widget)
        
        # File activities table
        self.file_activities_table = QTableWidget()
        self.file_activities_table.setColumnCount(3)
        self.file_activities_table.setHorizontalHeaderLabels([
            "File Name", "Change Type", "Time"
        ])
        layout.addWidget(self.file_activities_table)
        
        self.tab_widget.addTab(file_activities_widget, "File Activities")

    def _update_dashboard(self):
        """Update dashboard data"""
        try:
            # Get actual activity data from file monitor
            file_activities_raw = self.file_monitor.get_recent_activities()  # Raw log entries
            self.logger.info(f"Fetched {len(file_activities_raw)} file activities from monitor.")
            # Map to dashboard table format
            file_activities = []
            for entry in file_activities_raw:
                file_activities.append({
                    'time': entry.get('timestamp', ''),
                    'type': entry.get('change_type', ''),
                    'severity': 'High' if entry.get('sensitive_data_detected') else 'Low',
                    'description': f"Sensitive data: {entry.get('sensitive_data')}" if entry.get('sensitive_data_detected') else '',
                    'status': 'Sensitive' if entry.get('sensitive_data_detected') else 'Normal'
                })
            self.logger.info(f"Mapped {len(file_activities)} activities for dashboard display.")
            self._update_activity_table(file_activities)

            # Update alerts table with detected sensitive data alerts
            alerts = []
            for entry in file_activities_raw:
                if entry.get('sensitive_data_detected'):
                    alerts.append({
                        'time': entry.get('timestamp', ''),
                        'type': 'Sensitive Data',
                        'severity': 'High',
                        'description': f"Sensitive data detected in {entry.get('file_name', '')}: {entry.get('sensitive_data')}",
                        'status': 'Active'
                    })
            self.logger.info(f"Generated {len(alerts)} alerts for display.")
            self._update_alerts_table(alerts)

            # Update risk assessment
            activity_data = {'sensitive_file_accesses': alerts}
            risk_assessment = self.risk_scorer.calculate_risk_score(activity_data)
            self._update_risk_assessment(risk_assessment)

        except Exception as e:
            self.logger.error(f"Error updating dashboard: {str(e)}")

    def _update_activity_table(self, activities):
        """Update the activity table with new data"""
        self.activity_table.setRowCount(len(activities))
        for i, activity in enumerate(activities):
            self.activity_table.setItem(i, 0, QTableWidgetItem(activity.get('time', '')))
            self.activity_table.setItem(i, 1, QTableWidgetItem(activity.get('type', '')))
            self.activity_table.setItem(i, 2, QTableWidgetItem(activity.get('severity', '')))
            self.activity_table.setItem(i, 3, QTableWidgetItem(activity.get('description', '')))
            self.activity_table.setItem(i, 4, QTableWidgetItem(activity.get('status', '')))

    def _update_alerts_table(self, alerts):
        """Update the alerts table with new data"""
        self.alerts_table.setRowCount(len(alerts))
        for i, alert in enumerate(alerts):
            self.alerts_table.setItem(i, 0, QTableWidgetItem(alert.get('time', '')))
            self.alerts_table.setItem(i, 1, QTableWidgetItem(alert.get('type', '')))
            self.alerts_table.setItem(i, 2, QTableWidgetItem(alert.get('severity', '')))
            self.alerts_table.setItem(i, 3, QTableWidgetItem(alert.get('description', '')))
            self.alerts_table.setItem(i, 4, QTableWidgetItem(alert.get('status', '')))

    def _update_risk_assessment(self, risk_assessment):
        """Update risk assessment display"""
        # Update risk score
        score = risk_assessment.get('overall_score', 0.0)
        self.risk_score_label.setText(f"Current Risk Score: {score:.2f}")
        
        # Update risk trend
        trend = self.risk_scorer.get_risk_trend()
        self.risk_trend_label.setText(f"Risk Trend: {trend['trend'].title()}")
        
        # Update risk categories
        categories = risk_assessment.get('categories', [])
        self.risk_table.setRowCount(len(categories))
        for i, category in enumerate(categories):
            self.risk_table.setItem(i, 0, QTableWidgetItem(category.get('name', '')))
            self.risk_table.setItem(i, 1, QTableWidgetItem(f"{category.get('score', 0.0):.2f}"))
            self.risk_table.setItem(i, 2, QTableWidgetItem(category.get('status', '')))
        
        # Update recommendations
        recommendations = risk_assessment.get('recommendations', [])
        self.recommendations_text.setText('\n'.join(f"• {rec}" for rec in recommendations))

    def _acknowledge_alert(self):
        """Acknowledge selected alert"""
        selected = self.alerts_table.selectedItems()
        if not selected:
            return
        
        # TODO: Implement alert acknowledgment
        self.logger.info("Alert acknowledgment requested")

    def _clear_alert(self):
        """Clear selected alert"""
        selected = self.alerts_table.selectedItems()
        if not selected:
            return
        
        # TODO: Implement alert clearing
        self.logger.info("Alert clearing requested")

    def _generate_report(self):
        """Generate risk assessment report"""
        try:
            format = self.report_format.currentText().lower()
            
            # Get current risk assessment
            activity_data = {}  # TODO: Get actual activity data
            risk_assessment = self.risk_scorer.calculate_risk_score(activity_data)
            
            # Generate report
            report_path = self.report_generator.generate_risk_report(risk_assessment, format)
            
            if report_path:
                QMessageBox.information(
                    self,
                    "Report Generated",
                    f"Risk assessment report has been generated:\n{report_path}"
                )
            else:
                QMessageBox.warning(
                    self,
                    "Report Generation Failed",
                    "Failed to generate risk assessment report"
                )
                
        except Exception as e:
            self.logger.error(f"Error generating report: {str(e)}")
            QMessageBox.critical(
                self,
                "Error",
                f"Error generating report: {str(e)}"
            )

    def _update_file_activities(self):
        """Update the file activities table with new data"""
        file_activities_raw = self.file_monitor.get_recent_activities()
        self.file_activities_table.setRowCount(len(file_activities_raw))
        for i, entry in enumerate(file_activities_raw):
            self.file_activities_table.setItem(i, 0, QTableWidgetItem(entry.get('file_name', '')))
            self.file_activities_table.setItem(i, 1, QTableWidgetItem(entry.get('change_type', '')))
            self.file_activities_table.setItem(i, 2, QTableWidgetItem(entry.get('timestamp', '')))

    def closeEvent(self, event):
        """Handle window close event"""
        self.update_timer.stop()
        event.accept()

def show_dashboard(dashboard):
    print("=== Dashboard ===")
    print("1. Alerts")
    print("2. Risk Assessment")
    print("3. Settings")
    print("4. File Activities")  # New option
    choice = input("Select an option: ")
    if choice == "4":
        display_file_activities(dashboard.file_monitor)  # Pass the file_monitor instance

def display_file_activities(file_monitor):
    file_activities = file_monitor.get_recent_activities()  # Method to get recent file activities
    for activity in file_activities:
        print(f"File: {activity['file_name']}, Change: {activity['change_type']}, Time: {activity['timestamp']}") 