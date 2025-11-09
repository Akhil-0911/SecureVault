"""
Simulate Behavioral Anomalies - Direct Log File Method
Writes behavioral events to a log file for dashboard display
"""

import json
from pathlib import Path
from datetime import datetime
import time

def print_header(text):
    print("\n" + "="*80)
    print(f"  {text}")
    print("="*80)

def create_behavioral_event(timestamp, user, activity, risk_score, anomaly_type, severity):
    """Create a behavioral event dictionary"""
    return {
        "timestamp": timestamp,
        "user": user,
        "activity": activity,
        "risk_score": risk_score,
        "anomaly_type": anomaly_type,
        "severity": severity
    }

def write_behavioral_events():
    """Write behavioral anomaly events to log file"""
    
    # Create logs directory if it doesn't exist
    logs_dir = Path("logs")
    logs_dir.mkdir(exist_ok=True)
    
    # Behavioral log file
    log_file = logs_dir / "behavioral_analysis.json"
    
    # Read existing data or create new
    if log_file.exists():
        with open(log_file, 'r') as f:
            data = json.load(f)
    else:
        data = {"behavioral_events": []}
    
    # Test events
    events = [
        {
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "user": "rapid_user",
            "activity": "Accessed 15 sensitive files in 30 seconds",
            "risk_score": "85",
            "anomaly_type": "Rapid File Access",
            "severity": "HIGH"
        },
        {
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "user": "unauthorized_user",
            "activity": "10 failed access attempts to restricted files",
            "risk_score": "75",
            "anomaly_type": "Failed Access Pattern",
            "severity": "HIGH"
        },
        {
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "user": "data_thief",
            "activity": "Copied 5 confidential files to USB drive",
            "risk_score": "95",
            "anomaly_type": "Data Exfiltration",
            "severity": "CRITICAL"
        },
        {
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "user": "disgruntled_employee",
            "activity": "Deleted 20 project files in rapid succession",
            "risk_score": "90",
            "anomaly_type": "Mass Deletion",
            "severity": "CRITICAL"
        },
        {
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "user": "night_worker",
            "activity": "Accessed sensitive files at 2:30 AM",
            "risk_score": "65",
            "anomaly_type": "Unusual Time Access",
            "severity": "MEDIUM"
        },
        {
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "user": "junior_staff",
            "activity": "Attempted to access executive-level documents",
            "risk_score": "70",
            "anomaly_type": "Privilege Escalation",
            "severity": "HIGH"
        },
        {
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "user": "normal_user",
            "activity": "Regular file access within normal hours",
            "risk_score": "10",
            "anomaly_type": "Normal Activity",
            "severity": "LOW"
        },
    ]
    
    # Add events
    for event in events:
        data["behavioral_events"].append(event)
    
    # Write to file
    with open(log_file, 'w') as f:
        json.dump(data, f, indent=2)
    
    return log_file, len(events)

def main():
    print_header("🧠 BEHAVIORAL ANALYSIS - LOG FILE METHOD")
    
    print("\n📋 This script creates behavioral anomaly events")
    print("   Events are written to: logs/behavioral_analysis.json")
    
    input("\nPress ENTER to generate behavioral events...")
    
    print("\n🔄 Writing behavioral anomaly events...")
    
    log_file, count = write_behavioral_events()
    
    print(f"\n✅ Successfully wrote {count} behavioral events!")
    print(f"📁 Log file: {log_file.absolute()}")
    
    print("\n📊 Events created:")
    print("   1. Rapid File Access (HIGH)")
    print("   2. Failed Access Pattern (HIGH)")
    print("   3. Data Exfiltration (CRITICAL)")
    print("   4. Mass Deletion (CRITICAL)")
    print("   5. Unusual Time Access (MEDIUM)")
    print("   6. Privilege Escalation (HIGH)")
    print("   7. Normal Activity (LOW)")
    
    print_header("🎯 NEXT STEP")
    print("\nNow we need to update the dashboard to read from this log file.")
    print("The dashboard currently reads behavioral data from file_monitor's")
    print("behavioral_analyzer. We need to add a method to read from the JSON log.")
    
    print("\n📝 Events logged to: logs/behavioral_analysis.json")
    print("\n" + "="*80 + "\n")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"\n❌ Error: {e}\n")
        import traceback
        traceback.print_exc()
