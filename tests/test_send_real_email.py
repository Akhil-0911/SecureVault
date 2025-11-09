"""
Send a real test email using the configured SMTP server
"""

import smtplib
import json
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

# Load config
with open('config.json', 'r') as f:
    config = json.load(f)

email_settings = config['email_settings']

# Email configuration
SMTP_SERVER = email_settings['smtp_server']
SMTP_PORT = email_settings['smtp_port']
SMTP_USERNAME = email_settings['smtp_username']
SMTP_PASSWORD = email_settings['smtp_password']

def send_test_email(recipient, subject, body):
    """Send a test email"""
    try:
        # Create message
        msg = MIMEMultipart()
        msg['From'] = SMTP_USERNAME
        msg['To'] = recipient
        msg['Subject'] = subject
        
        # Add body
        msg.attach(MIMEText(body, 'plain'))
        
        # Connect to SMTP server
        print(f"\n🔌 Connecting to {SMTP_SERVER}:{SMTP_PORT}...")
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            print("✅ Connected!")
            
            # Start TLS encryption
            print("🔐 Starting TLS encryption...")
            server.starttls()
            print("✅ TLS enabled!")
            
            # Login
            print(f"🔑 Logging in as {SMTP_USERNAME}...")
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
            print("✅ Logged in!")
            
            # Send email
            print(f"📧 Sending email to {recipient}...")
            server.send_message(msg)
            print("✅ Email sent successfully!")
            
        return True
        
    except Exception as e:
        print(f"❌ Error sending email: {str(e)}")
        return False


if __name__ == "__main__":
    print("\n" + "="*80)
    print("📧 SEND REAL TEST EMAIL")
    print("="*80)
    
    print(f"\n📋 Email Configuration:")
    print(f"   Server: {SMTP_SERVER}:{SMTP_PORT}")
    print(f"   From: {SMTP_USERNAME}")
    
    # Get recipient
    print("\n" + "="*80)
    recipient = input("Enter recipient email address: ").strip()
    
    if not recipient:
        print("❌ No recipient provided. Exiting.")
        exit(1)
    
    # Email details
    subject = f"SecureVault Test Email - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    body = f"""Hello!

This is a test email sent from SecureVault Email Monitoring System.

Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
From: SecureVault Monitoring System
Purpose: Testing email sending functionality

If you received this email, the email monitoring system is working correctly!

Best regards,
SecureVault Team
"""
    
    print(f"\n📧 Email Details:")
    print(f"   To: {recipient}")
    print(f"   Subject: {subject}")
    print(f"   Body: {len(body)} characters")
    
    print("\n" + "="*80)
    confirm = input("Send this email? (yes/no): ").strip().lower()
    
    if confirm in ['yes', 'y']:
        print("\n" + "="*80)
        print("🚀 SENDING EMAIL...")
        print("="*80)
        
        success = send_test_email(recipient, subject, body)
        
        print("\n" + "="*80)
        if success:
            print("✅ TEST COMPLETE - EMAIL SENT SUCCESSFULLY!")
        else:
            print("❌ TEST FAILED - EMAIL NOT SENT")
        print("="*80 + "\n")
    else:
        print("\n❌ Email sending cancelled.\n")
