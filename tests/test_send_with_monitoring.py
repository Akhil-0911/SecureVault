"""
Send real email with SecureVault monitoring and blocking
This script demonstrates REAL email sending with content analysis
"""

import smtplib
import sys
import json
from pathlib import Path
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

# Add project to path
sys.path.insert(0, str(Path(__file__).parent))

from src.email_upload_monitoring.email_monitor import EmailMonitor
from src.utils.config import Config


def send_email_with_monitoring(recipient, subject, body, attachments=None):
    """Send email with SecureVault monitoring"""
    
    # Initialize monitoring
    config_obj = Config('config.json')
    
    # Load the config properly
    with open('config.json', 'r') as f:
        config_data = json.load(f)
    
    email_monitor = EmailMonitor(config_obj)
    
    # Prepare email data for checking
    email_data = {
        'subject': subject,
        'recipients': recipient,
        'body': body,
        'attachments': attachments or [],
        'message_id': f"test_{datetime.now().timestamp()}"
    }
    
    print("\n" + "="*80)
    print("🔍 CHECKING EMAIL FOR SENSITIVE DATA...")
    print("="*80)
    
    # Check email for violations
    is_blocked = email_monitor.check_outgoing_email(email_data)
    
    if is_blocked:
        print("\n❌ EMAIL BLOCKED BY SECUREVAULT!")
        print("   Reason: Sensitive data detected")
        print("   The email will NOT be sent.")
        print("   Check logs/email_monitoring.json for details.")
        return False
    
    print("\n✅ Email passed security check - ALLOWED to send")
    
    # If allowed, send the email
    print("\n" + "="*80)
    print("📧 SENDING EMAIL...")
    print("="*80)
    
    try:
        # Get email settings from config data
        email_settings = config_data.get('email_settings', {})
        
        smtp_server = email_settings.get('smtp_server', 'smtp.gmail.com')
        smtp_port = email_settings.get('smtp_port', 587)
        smtp_username = email_settings.get('smtp_username', '')
        smtp_password = email_settings.get('smtp_password', '')
        
        # Create message
        msg = MIMEMultipart()
        msg['From'] = smtp_username
        msg['To'] = recipient
        msg['Subject'] = subject
        msg.attach(MIMEText(body, 'plain'))
        
        # Connect and send
        print(f"🔌 Connecting to {smtp_server}:{smtp_port}...")
        with smtplib.SMTP(smtp_server, smtp_port) as server:
            print("✅ Connected!")
            print("🔐 Starting TLS encryption...")
            server.starttls()
            print("✅ TLS enabled!")
            print(f"🔑 Logging in as {smtp_username}...")
            server.login(smtp_username, smtp_password)
            print("✅ Logged in!")
            print(f"📧 Sending email to {recipient}...")
            server.send_message(msg)
            print("✅ Email sent to server!")
            
        print("✅ EMAIL SENT SUCCESSFULLY!")
        return True
        
    except Exception as e:
        print(f"❌ Error sending email: {str(e)}")
        return False


if __name__ == "__main__":
    print("\n" + "="*80)
    print("📧 SECUREVAULT - SEND EMAIL WITH MONITORING")
    print("="*80)
    print("\n💡 This script:")
    print("   1. Checks email for sensitive data")
    print("   2. BLOCKS email if violations found")
    print("   3. Sends email only if safe")
    print("   4. Logs all events to logs/email_monitoring.json")
    
    # Test scenarios
    scenarios = [
        {
            'name': 'Safe Email (No Sensitive Data)',
            'recipient': 'techtitanz2024@gmail.com',
            'subject': 'SecureVault Test - Safe Email',
            'body': '''Hello!

This is a safe test email with no sensitive information.

Project update: The new feature is ready for review.
Meeting scheduled for tomorrow at 10 AM.

Best regards,
SecureVault Team'''
        },
        {
            'name': 'BLOCKED Email (Contains SSN)',
            'recipient': 'techtitanz2024@gmail.com',
            'subject': 'SecureVault Test - BLOCKED Email',
            'body': '''CONFIDENTIAL:

Employee SSN: 123-45-6789

This email should be BLOCKED!'''
        },
        {
            'name': 'BLOCKED Email (Contains Credit Card)',
            'recipient': 'techtitanz2024@gmail.com',
            'subject': 'SecureVault Test - Payment Info',
            'body': '''Payment details:

Credit Card: 4532-1234-5678-9010

This should also be BLOCKED!'''
        }
    ]
    
    print("\n" + "="*80)
    print("📋 AVAILABLE TEST SCENARIOS:")
    print("="*80)
    
    for i, scenario in enumerate(scenarios, 1):
        print(f"\n{i}. {scenario['name']}")
        print(f"   Subject: {scenario['subject']}")
        print(f"   Body preview: {scenario['body'][:50]}...")
    
    print("\n" + "="*80)
    choice = input("Select scenario (1-3) or 'q' to quit: ").strip()
    
    if choice == 'q':
        print("\n❌ Cancelled.\n")
        exit(0)
    
    try:
        scenario_idx = int(choice) - 1
        if 0 <= scenario_idx < len(scenarios):
            scenario = scenarios[scenario_idx]
            
            print("\n" + "="*80)
            print(f"🚀 TESTING: {scenario['name']}")
            print("="*80)
            
            success = send_email_with_monitoring(
                recipient=scenario['recipient'],
                subject=scenario['subject'],
                body=scenario['body']
            )
            
            print("\n" + "="*80)
            if success:
                print("✅ TEST COMPLETE - Email sent!")
                print(f"📬 Check {scenario['recipient']} inbox")
            else:
                print("🚫 TEST COMPLETE - Email blocked or failed")
            print("📁 Check logs/email_monitoring.json for event log")
            print("="*80 + "\n")
        else:
            print("\n❌ Invalid selection.\n")
    except ValueError:
        print("\n❌ Invalid input.\n")
