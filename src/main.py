#!/usr/bin/env python3

import sys
import os
from PyQt5.QtWidgets import QApplication, QMessageBox
from PyQt5.QtGui import QFont
from PyQt5.QtCore import QTimer

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.dashboard_reporting.modern_dashboard import ModernDashboard

def print_system_info():
    """Print system information and available features"""
    print("=" * 80)
    print(" " * 20 + "SecureVault DLP System - Full Monitoring Mode")
    print("=" * 80)
    print("\n📊 CORE FEATURES:")
    print("  ✓ Real-time File Monitoring (56+ patterns)")
    print("  ✓ Clipboard Monitoring (copy/paste tracking)")
    print("  ✓ Behavioral Analysis (anomaly detection)")
    print("  ✓ Screen Capture Monitoring")
    print("  ✓ Email Monitoring (SMTP/IMAP)")
    print("  ✓ USB/Drive Monitoring")
    print("  ✓ Policy Engine (role-based access)")
    
    print("\n🔍 DETECTION PATTERNS:")
    print("  • Indian PII: Aadhaar, PAN, IFSC, GST, UPI, Voter ID, Passport")
    print("  • US PII: SSN, Credit Cards, Phone Numbers")
    print("  • API Keys: AWS, GitHub, Google, Azure, Slack")
    print("  • Financial: IBAN, SWIFT, Bitcoin, Ethereum")
    print("  • Network: IP addresses, MAC addresses, URLs")
    print("  • Custom Keywords: Project-specific sensitive terms")
    
    print("\n📈 MONITORING CAPABILITIES:")
    print("  • File operations: create, modify, delete, move")
    print("  • Clipboard events: copy, paste with content analysis")
    print("  • Behavioral flags: unusual access patterns, time-based alerts")
    print("  • Risk scoring: HIGH/MEDIUM/LOW severity classification")
    
    print("\n📄 REPORTING:")
    print("  • Professional PDF reports with charts")
    print("  • CSV exports for data analysis")
    print("  • Real-time alerts and notifications")
    print("  • Historical activity logs")
    
    print("\n" + "=" * 80)
    print("\n🚀 Starting Dashboard...\n")

def main():
    """Main entry point for SecureVault DLP System"""
    # Print system information
    print_system_info()
    
    # Create Qt application
    app = QApplication(sys.argv)
    
    # Set application-wide font and style
    font = QFont("Segoe UI", 9)
    app.setFont(font)
    
    # Set application properties
    app.setApplicationName("SecureVault DLP System")
    app.setOrganizationName("SecureVault")
    app.setApplicationVersion("2.0")
    
    try:
        # Create and show dashboard
        dashboard = ModernDashboard()
        dashboard.show()
        
        # Auto-start monitoring after 1 second (gives UI time to load)
        def auto_start_monitoring():
            """Automatically start monitoring when dashboard is ready"""
            if dashboard.file_monitor or dashboard.clipboard_monitor:
                print("\n⚡ Auto-starting monitoring in 1 second...")
                QTimer.singleShot(1000, dashboard.start_monitoring)
            else:
                print("\n⚠️  Warning: Monitoring components not initialized")
                print("   Please check configuration and try manual start")
        
        # Schedule auto-start after dashboard is fully loaded
        QTimer.singleShot(500, auto_start_monitoring)
        
        # Run application
        print("\n✓ Dashboard launched successfully")
        print("📌 Click 'Start Monitoring' to begin if not auto-started")
        print("📌 Use Ctrl+C in terminal or File→Exit to quit\n")
        
        sys.exit(app.exec_())
        
    except Exception as e:
        print(f"\n❌ Error launching dashboard: {e}")
        import traceback
        traceback.print_exc()
        
        # Show error dialog
        error_msg = QMessageBox()
        error_msg.setIcon(QMessageBox.Critical)
        error_msg.setWindowTitle("SecureVault - Launch Error")
        error_msg.setText(f"Failed to launch dashboard:\n\n{str(e)}")
        error_msg.setInformativeText("Please check the console for details.")
        error_msg.exec_()
        
        sys.exit(1)

if __name__ == "__main__":
    main() 