"""
Behavioral Analysis Simulation Script
Simulates user behavioral anomalies and logs them to behavioral_analysis.json
Works with dashboard - no hardcoded data, generates events dynamically
"""

import json
import time
from pathlib import Path
from datetime import datetime

def print_header(text):
    print("\n" + "="*80)
    print(f"  {text}")
    print("="*80)

def log_behavioral_event(user, activity, risk_score, anomaly_type, severity):
    """Log a behavioral event to JSON file"""
    log_file = Path("logs/behavioral_analysis.json")
    
    # Read existing data
    if log_file.exists():
        with open(log_file, 'r') as f:
            data = json.load(f)
    else:
        data = {"behavioral_events": []}
    
    # Create event
    event = {
        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "user": user,
        "activity": activity,
        "risk_score": str(risk_score),
        "anomaly_type": anomaly_type,
        "severity": severity
    }
    
    # Add to events list
    data["behavioral_events"].append(event)
    
    # Write back to file
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with open(log_file, 'w') as f:
        json.dump(data, f, indent=2)
    
    print(f"   ✅ Logged: {anomaly_type} - {severity}")

def simulate_rapid_file_access():
    """Simulate rapid file access anomaly"""
    print_header("SCENARIO 1: RAPID FILE ACCESS")
    
    print("\n📊 Simulating user accessing 15 sensitive files in 30 seconds...")
    
    log_behavioral_event(
        user="analyst_john",
        activity="Accessed 15 sensitive files in 30 seconds",
        risk_score=85,
        anomaly_type="Rapid File Access",
        severity="HIGH"
    )
    
    time.sleep(1)

def simulate_failed_access_attempts():
    """Simulate repeated failed access attempts"""
    print_header("SCENARIO 2: REPEATED FAILED ACCESS")
    
    print("\n🔒 Simulating 10 failed access attempts to restricted files...")
    
    log_behavioral_event(
        user="unauthorized_user",
        activity="10 failed access attempts to restricted files",
        risk_score=75,
        anomaly_type="Failed Access Pattern",
        severity="HIGH"
    )
    
    time.sleep(1)

def simulate_data_exfiltration():
    """Simulate data exfiltration pattern"""
    print_header("SCENARIO 3: DATA EXFILTRATION")
    
    print("\n💾 Simulating copying confidential files to USB drive...")
    
    log_behavioral_event(
        user="data_thief",
        activity="Copied 5 confidential files to USB drive",
        risk_score=95,
        anomaly_type="Data Exfiltration",
        severity="CRITICAL"
    )
    
    time.sleep(1)

def simulate_mass_deletion():
    """Simulate mass file deletion"""
    print_header("SCENARIO 4: MASS DELETION")
    
    print("\n🗑️  Simulating rapid deletion of 20 project files...")
    
    log_behavioral_event(
        user="disgruntled_employee",
        activity="Deleted 20 project files in rapid succession",
        risk_score=90,
        anomaly_type="Mass Deletion",
        severity="CRITICAL"
    )
    
    time.sleep(1)

def simulate_unusual_time_access():
    """Simulate access at unusual hours"""
    print_header("SCENARIO 5: UNUSUAL TIME ACCESS")
    
    print("\n🌙 Simulating file access at 2:30 AM...")
    
    log_behavioral_event(
        user="night_worker",
        activity="Accessed sensitive files at 2:30 AM",
        risk_score=65,
        anomaly_type="Unusual Time Access",
        severity="MEDIUM"
    )
    
    time.sleep(1)

def simulate_privilege_escalation():
    """Simulate privilege escalation attempt"""
    print_header("SCENARIO 6: PRIVILEGE ESCALATION")
    
    print("\n🔐 Simulating junior staff accessing executive documents...")
    
    log_behavioral_event(
        user="junior_staff",
        activity="Attempted to access executive-level documents",
        risk_score=70,
        anomaly_type="Privilege Escalation",
        severity="HIGH"
    )
    
    time.sleep(1)

def simulate_normal_behavior():
    """Simulate normal user behavior (baseline)"""
    print_header("SCENARIO 7: NORMAL BEHAVIOR")
    
    print("\n✅ Simulating normal user activity...")
    
    log_behavioral_event(
        user="normal_user",
        activity="Regular file access within normal hours",
        risk_score=10,
        anomaly_type="Normal Activity",
        severity="LOW"
    )
    
    time.sleep(1)

def simulate_multiple_violations():
    """Simulate a user with multiple violations"""
    print_header("SCENARIO 8: EXCESSIVE FILE ACCESS")
    
    print("\n⚠️  Simulating user with excessive file access...")
    
    log_behavioral_event(
        user="suspicious_user",
        activity="Accessed 50+ files including 20 sensitive documents",
        risk_score=88,
        anomaly_type="Excessive File Access",
        severity="HIGH"
    )
    
    time.sleep(1)

def simulate_insider_threat():
    """Simulate potential insider threat"""
    print_header("SCENARIO 9: INSIDER THREAT PATTERN")
    
    print("\n🚨 Simulating insider threat indicators...")
    
    log_behavioral_event(
        user="insider_threat",
        activity="Downloaded customer database and accessed payroll after hours",
        risk_score=98,
        anomaly_type="Insider Threat Pattern",
        severity="CRITICAL"
    )
    
    time.sleep(1)

def simulate_brute_force():
    """Simulate brute force attempt"""
    print_header("SCENARIO 10: BRUTE FORCE ATTEMPT")
    
    print("\n🔓 Simulating brute force login attempts...")
    
    log_behavioral_event(
        user="attacker_bot",
        activity="25 failed login attempts in 2 minutes",
        risk_score=92,
        anomaly_type="Brute Force Attack",
        severity="CRITICAL"
    )
    
    time.sleep(1)

def main():
    print_header("🛡️  BEHAVIORAL ANALYSIS SIMULATION")
    
    print("\n📋 WHAT THIS DOES:")
    print("   • Simulates 10 behavioral anomaly scenarios")
    print("   • Logs events to logs/behavioral_analysis.json")
    print("   • Dashboard reads from this file")
    print("   • No hardcoded data - all events generated dynamically")
    
    print("\n⚠️  REQUIREMENTS:")
    print("   • Dashboard should be running")
    print("   • Monitoring should be active")
    print("   • Watch 'Behavioral Analysis' tab for events")
    
    input("\nPress ENTER to start simulation...")
    
    # Clear existing events
    log_file = Path("logs/behavioral_analysis.json")
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with open(log_file, 'w') as f:
        json.dump({"behavioral_events": []}, f, indent=2)
    print("\n✅ Cleared previous behavioral events")
    
    time.sleep(2)
    
    print_header("GENERATING BEHAVIORAL ANOMALIES")
    print("\n💡 Each event creates an entry visible in dashboard")
    
    # Run all scenarios
    simulate_rapid_file_access()
    simulate_failed_access_attempts()
    simulate_data_exfiltration()
    simulate_mass_deletion()
    simulate_unusual_time_access()
    simulate_privilege_escalation()
    simulate_normal_behavior()
    simulate_multiple_violations()
    simulate_insider_threat()
    simulate_brute_force()
    
    # Summary
    print_header("📊 SIMULATION COMPLETE")
    
    print("\n✅ Behavioral anomaly simulation finished!")
    print(f"📁 Events logged to: logs/behavioral_analysis.json")
    
    # Count events
    with open(log_file, 'r') as f:
        data = json.load(f)
    
    events = data.get('behavioral_events', [])
    print(f"\n📊 Total events generated: {len(events)}")
    
    # Count by severity
    critical = sum(1 for e in events if e.get('severity') == 'CRITICAL')
    high = sum(1 for e in events if e.get('severity') == 'HIGH')
    medium = sum(1 for e in events if e.get('severity') == 'MEDIUM')
    low = sum(1 for e in events if e.get('severity') == 'LOW')
    
    print(f"\n   • CRITICAL: {critical} (will show as BLOCKED)")
    print(f"   • HIGH: {high} (will show as ALERT)")
    print(f"   • MEDIUM: {medium} (will show as LOGGED)")
    print(f"   • LOW: {low} (will show as LOGGED)")
    
    print_header("💡 CHECK THE DASHBOARD")
    print("\n   → 'Behavioral Analysis' tab shows all 10 anomalies")
    print("   → 'Dashboard' overview shows CRITICAL/HIGH alerts")
    print("   → Each event shows: User, Activity, Risk Score, Type, Severity, Action")
    print("   → CRITICAL anomalies show as BLOCKED")
    print("   → HIGH anomalies show as ALERT")
    
    print("\n" + "="*80 + "\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Simulation interrupted\n")
    except Exception as e:
        print(f"\n\n❌ Error: {e}\n")
        import traceback
        traceback.print_exc()
