"""
Behavioral Analysis Test Script
Simulates abnormal user behaviors to test SecureVault's anomaly detection
"""

import time
import sys
from pathlib import Path
from datetime import datetime
import random
import json

# Add project to path
sys.path.insert(0, str(Path(__file__).parent))

from src.behavioral_analysis.behavioral_analyzer import BehavioralAnalyzer
from src.utils.config import load_config

def print_header(text):
    print("\n" + "="*80)
    print(f"  {text}")
    print("="*80)

def print_activity(activity_type, description, is_anomaly=False):
    """Print activity with formatting"""
    icon = "🚨" if is_anomaly else "✅"
    status = "ANOMALY DETECTED" if is_anomaly else "Normal"
    print(f"\n{icon} {activity_type}: {description}")
    print(f"   Status: {status}")

def simulate_rapid_file_access(analyzer, user="test_user"):
    """Simulate rapid access to multiple sensitive files"""
    print_header("TEST 1: RAPID FILE ACCESS ANOMALY")
    
    print("\n📊 Simulating user accessing many files in short time...")
    print("   This should trigger 'Rapid File Access' anomaly")
    
    sensitive_files = [
        "employees_ssn.xlsx",
        "payroll_data.csv",
        "client_credit_cards.txt",
        "confidential_contracts.pdf",
        "financial_report_Q4.xlsx",
        "hr_records_2025.docx",
        "customer_database.db",
        "passwords_backup.txt",
        "api_keys.json",
        "medical_records.pdf",
        "tax_documents.xlsx",
        "bank_statements.pdf",
        "employee_salaries.csv",
        "security_audit.txt",
        "trade_secrets.docx"
    ]
    
    # Access 15 files in 30 seconds (rapid)
    for i, filename in enumerate(sensitive_files, 1):
        file_path = f'C:\\Sensitive\\{filename}'
        
        # Track file access
        analyzer.track_file_access(
            file_path=file_path,
            operation='read',
            user=user,
            sensitive=True  # Mark as sensitive file
        )
        
        print(f"   [{i:2d}/15] Accessed: {filename}")
        
        if anomaly:
            print_activity(
                "Rapid Access Detected",
                f"User accessed {i} sensitive files in short period",
                is_anomaly=True
            )
            print(f"   Severity: {anomaly.severity}")
            print(f"   Pattern: {anomaly.pattern_type}")
        
        time.sleep(2)  # 2 seconds between files = 30 seconds total
    
    return analyzer

def simulate_unusual_access_times(analyzer, user="night_worker"):
    """Simulate file access at unusual hours"""
    print_header("TEST 2: UNUSUAL ACCESS TIME ANOMALY")
    
    print("\n🌙 Simulating file access at unusual hours (2 AM, 3 AM, etc.)...")
    print("   This should trigger 'Unusual Time Access' anomaly")
    
    unusual_hours = [2, 3, 4, 1, 5]  # 2 AM, 3 AM, etc.
    
    for i, hour in enumerate(unusual_hours, 1):
        # Track file access with unusual hour
        anomaly = analyzer.track_file_access(
            file_path='C:\\Confidential\\financial_data.xlsx',
            operation='read',
            user=user,
            file_size=500000,
            classification='CONFIDENTIAL',
            access_time=datetime.now().replace(hour=hour)
        )
        
        print(f"   [{i}/5] Access at: {hour:02d}:00 ({hour} AM)")
        
        if anomaly:
            print_activity(
                "Unusual Time Access",
                f"File accessed at {hour}:00 AM",
                is_anomaly=True
            )
            print(f"   Severity: {anomaly.severity}")
        
        time.sleep(1)
    
    return analyzer

def simulate_failed_access_attempts(analyzer, user="unauthorized_user"):
    """Simulate repeated failed access attempts"""
    print_header("TEST 3: REPEATED FAILED ACCESS ATTEMPTS")
    
    print("\n🔒 Simulating repeated failed access to restricted files...")
    print("   This should trigger 'Repeated Failed Access' anomaly")
    
    restricted_files = [
        "executive_compensation.xlsx",
        "merger_plans_confidential.pdf",
        "patent_designs.dwg",
        "source_code_proprietary.zip",
        "customer_ssn_database.db"
    ]
    
    for i in range(10):  # 10 failed attempts
        filename = random.choice(restricted_files)
        
        # Track failed access (using a special classification or operation)
        anomaly = analyzer.track_file_access(
            file_path=f'C:\\Restricted\\{filename}',
            operation='access_denied',
            user=user,
            file_size=0,
            classification='RESTRICTED'
        )
        
        print(f"   [{i+1:2d}/10] Failed access: {filename}")
        
        if anomaly:
            print_activity(
                "Suspicious Access Pattern",
                f"{i+1} failed access attempts detected",
                is_anomaly=True
            )
            print(f"   Severity: {anomaly.severity}")
            print(f"   ⚠️  User may be attempting unauthorized access!")
        
        time.sleep(1.5)
    
    return analyzer

def simulate_data_exfiltration_pattern(analyzer, user="data_thief"):
    """Simulate pattern suggesting data exfiltration"""
    print_header("TEST 4: DATA EXFILTRATION PATTERN")
    
    print("\n💾 Simulating suspicious data copying pattern...")
    print("   Multiple sensitive files copied to USB/external location")
    
    actions = [
        ("read", "C:\\HR\\employee_records.xlsx"),
        ("write", "D:\\USB\\employee_records.xlsx"),
        ("read", "C:\\Finance\\payroll_2025.csv"),
        ("write", "D:\\USB\\payroll_2025.csv"),
        ("read", "C:\\Legal\\contracts.zip"),
        ("write", "D:\\USB\\contracts.zip"),
        ("read", "C:\\Research\\proprietary_data.db"),
        ("write", "D:\\USB\\proprietary_data.db"),
        ("read", "C:\\Customers\\client_list.xlsx"),
        ("write", "D:\\USB\\client_list.xlsx"),
    ]
    
    for i, (action, filepath) in enumerate(actions, 1):
        anomaly = analyzer.track_file_access(
            file_path=filepath,
            operation=action,
            user=user,
            file_size=random.randint(50000, 2000000),
            classification='CONFIDENTIAL'
        )
        
        print(f"   [{i:2d}/10] {action.upper()}: {Path(filepath).name}")
        
        if anomaly:
            print_activity(
                "Data Exfiltration Suspected",
                f"Copying sensitive files to external drive",
                is_anomaly=True
            )
            print(f"   Severity: {anomaly.severity}")
            print(f"   ⚠️  Possible data theft in progress!")
        
        time.sleep(1)
    
    return analyzer

def simulate_privilege_escalation_attempts(analyzer, user="regular_user"):
    """Simulate attempts to access files above user's permission level"""
    print_header("TEST 5: PRIVILEGE ESCALATION ATTEMPTS")
    
    print("\n🔐 Simulating user trying to access files beyond their role...")
    print("   Regular user accessing executive/admin files")
    
    high_privilege_files = [
        ("C:\\Executive\\board_meeting_minutes.pdf", "RESTRICTED"),
        ("C:\\Admin\\system_passwords.txt", "RESTRICTED"),
        ("C:\\HR\\salary_bands.xlsx", "CONFIDENTIAL"),
        ("C:\\Finance\\budget_2026.xlsx", "CONFIDENTIAL"),
        ("C:\\Security\\audit_logs.db", "RESTRICTED"),
        ("C:\\Legal\\litigation_strategy.docx", "RESTRICTED"),
    ]
    
    for i, (filepath, classification) in enumerate(high_privilege_files, 1):
        anomaly = analyzer.track_file_access(
            file_path=filepath,
            operation='read',
            user=user,
            file_size=random.randint(100000, 1000000),
            classification=classification
        )
        
        print(f"   [{i}/6] Attempted: {Path(filepath).name}")
        
        if anomaly:
            print_activity(
                "Privilege Escalation Attempt",
                f"Employee trying to access {classification} file",
                is_anomaly=True
            )
            print(f"   Severity: {anomaly.severity}")
        
        time.sleep(1)
    
    return analyzer

def simulate_mass_deletion_pattern(analyzer, user="disgruntled_employee"):
    """Simulate mass file deletion (insider threat)"""
    print_header("TEST 6: MASS DELETION PATTERN")
    
    print("\n🗑️  Simulating mass file deletion...")
    print("   This could indicate insider threat or sabotage")
    
    for i in range(20):  # Delete 20 files rapidly
        anomaly = analyzer.track_file_access(
            file_path=f'C:\\Projects\\project_{i+1}.docx',
            operation='delete',
            user=user,
            file_size=random.randint(10000, 500000),
            classification='INTERNAL'
        )
        
        print(f"   [{i+1:2d}/20] Deleted: project_{i+1}.docx")
        
        if anomaly and (i+1) % 5 == 0:
            print_activity(
                "Mass Deletion Detected",
                f"{i+1} files deleted in short period",
                is_anomaly=True
            )
            print(f"   Severity: {anomaly.severity}")
            print(f"   ⚠️  Possible insider threat!")
        
        time.sleep(0.5)
    
    return analyzer

def simulate_normal_behavior(analyzer, user="normal_user"):
    """Simulate normal, expected user behavior for comparison"""
    print_header("TEST 7: NORMAL BEHAVIOR (BASELINE)")
    
    print("\n✅ Simulating normal user behavior...")
    print("   This should NOT trigger anomaly alerts")
    
    normal_activities = [
        ("read", "C:\\Users\\normal_user\\Documents\\report.docx", "PUBLIC"),
        ("write", "C:\\Users\\normal_user\\Documents\\notes.txt", "PUBLIC"),
        ("read", "C:\\Shared\\team_calendar.xlsx", "PUBLIC"),
        ("read", "C:\\Users\\normal_user\\Downloads\\presentation.pptx", "PUBLIC"),
        ("write", "C:\\Users\\normal_user\\Documents\\draft.docx", "PUBLIC"),
    ]
    
    for i, (action, filepath, classification) in enumerate(normal_activities, 1):
        anomaly = analyzer.track_file_access(
            file_path=filepath,
            operation=action,
            user=user,
            file_size=random.randint(5000, 50000),
            classification=classification
        )
        
        print(f"   [{i}/5] {action.upper()}: {Path(filepath).name}")
        
        if anomaly:
            print(f"   ⚠️  Unexpected anomaly detected!")
        else:
            print(f"   ✅ Normal activity")
        
        time.sleep(2)
    
    return analyzer

def main():
    print_header("🛡️  BEHAVIORAL ANALYSIS TEST SUITE")
    
    print("\n📊 WHAT THIS TESTS:")
    print("   • Rapid file access detection")
    print("   • Unusual access time monitoring")
    print("   • Failed access attempt tracking")
    print("   • Data exfiltration pattern recognition")
    print("   • Privilege escalation detection")
    print("   • Mass deletion alerts")
    print("   • Normal behavior baseline")
    
    print("\n⚠️  REQUIREMENTS:")
    print("   • Dashboard should be running for real-time visualization")
    print("   • Behavioral Analysis tab will show detected anomalies")
    
    input("\nPress ENTER to start behavioral analysis tests...")
    
    # Initialize behavioral analyzer
    print("\n🔄 Initializing behavioral analyzer...")
    config = load_config()
    analyzer = BehavioralAnalyzer(config)
    print("✅ Behavioral analyzer ready")
    
    time.sleep(2)
    
    # Run all test scenarios
    try:
        analyzer = simulate_rapid_file_access(analyzer, user="analyst_john")
        time.sleep(3)
        
        analyzer = simulate_unusual_access_times(analyzer, user="night_worker")
        time.sleep(3)
        
        analyzer = simulate_failed_access_attempts(analyzer, user="unauthorized_user")
        time.sleep(3)
        
        analyzer = simulate_data_exfiltration_pattern(analyzer, user="suspicious_employee")
        time.sleep(3)
        
        analyzer = simulate_privilege_escalation_attempts(analyzer, user="junior_staff")
        time.sleep(3)
        
        analyzer = simulate_mass_deletion_pattern(analyzer, user="disgruntled_employee")
        time.sleep(3)
        
        analyzer = simulate_normal_behavior(analyzer, user="regular_employee")
        
    except Exception as e:
        print(f"\n❌ Error during testing: {e}")
        import traceback
        traceback.print_exc()
    
    # Summary
    print_header("📊 TEST SUMMARY")
    
    print("\n✅ All behavioral analysis tests completed!")
    print("\n📈 Anomaly Detection Results:")
    print("   • Rapid File Access: TESTED")
    print("   • Unusual Access Times: TESTED")
    print("   • Failed Access Attempts: TESTED")
    print("   • Data Exfiltration: TESTED")
    print("   • Privilege Escalation: TESTED")
    print("   • Mass Deletion: TESTED")
    print("   • Normal Behavior: TESTED (baseline)")
    
    # Get behavioral summary
    try:
        summary = analyzer.get_anomaly_summary()
        if summary:
            print(f"\n📊 Behavioral Summary:")
            print(f"   Total Anomalies: {summary.get('total_anomalies', 0)}")
            print(f"   Critical: {summary.get('severity_breakdown', {}).get('CRITICAL', 0)}")
            print(f"   High: {summary.get('severity_breakdown', {}).get('HIGH', 0)}")
            print(f"   Medium: {summary.get('severity_breakdown', {}).get('MEDIUM', 0)}")
            
            # Get recent anomalies
            anomalies = analyzer.get_recent_anomalies(limit=10)
            if anomalies:
                print(f"\n🚨 Recent Anomalies ({len(anomalies)}):")
                for anom in anomalies[:5]:  # Show first 5
                    print(f"   • {anom.get('pattern_type', 'Unknown')}: {anom.get('description', 'N/A')}")
    except Exception as e:
        print(f"\n⚠️  Could not retrieve summary: {e}")
    
    print_header("🎯 NEXT STEPS")
    print("\n   1. Check dashboard 'Behavioral Analysis' tab")
    print("   2. Verify anomalies are displayed with risk scores")
    print("   3. Review 'Dashboard' overview for critical alerts")
    print("   4. Check user risk profiles and activity patterns")
    
    print("\n💡 Expected Results:")
    print("   • 6 different anomaly types detected")
    print("   • Risk scores calculated for suspicious activities")
    print("   • High-risk users flagged (unauthorized_user, data_thief, etc.)")
    print("   • Normal user shows no anomalies")
    
    print("\n" + "="*80 + "\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Test interrupted by user\n")
    except Exception as e:
        print(f"\n\n❌ Error: {e}\n")
        import traceback
        traceback.print_exc()
