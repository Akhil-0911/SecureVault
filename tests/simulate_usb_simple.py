"""
SecureVault - Simple USB Simulation for Dashboard
Writes events to shared JSON file that dashboard reads in real-time
"""

import os
import json
import time
from pathlib import Path
from datetime import datetime


def add_transfer_event(drive_log_file, transfer_data):
    """Add a transfer event to the log file"""
    # Read current data
    if drive_log_file.exists():
        with open(drive_log_file, 'r') as f:
            data = json.load(f)
    else:
        data = {"transfers": [], "statistics": {}}
    
    # Add new transfer
    data["transfers"].append(transfer_data)
    
    # Update statistics
    stats = data.get("statistics", {})
    stats["total_transfers"] = len(data["transfers"])
    
    if transfer_data["status"] == "ALLOWED":
        stats["transfers_allowed"] = stats.get("transfers_allowed", 0) + 1
    elif transfer_data["status"] == "BLOCKED":
        stats["transfers_blocked"] = stats.get("transfers_blocked", 0) + 1
        if transfer_data.get("sensitive_data_found"):
            stats["sensitive_files_detected"] = stats.get("sensitive_files_detected", 0) + 1
    
    data["statistics"] = stats
    
    # Write back
    with open(drive_log_file, 'w') as f:
        json.dump(data, f, indent=2)


def simulate_usb_events():
    """Simulate USB events by writing to shared log file"""
    
    print("\n" + "="*80)
    print("🔌 USB DRIVE SIMULATION - Dashboard Integration")
    print("="*80)
    print("\n💡 This creates simulated USB events visible in the dashboard")
    print("📊 Watch the 'External Drives' tab for real-time updates!")
    print("\n⏰ Starting simulation in 3 seconds...\n")
    time.sleep(3)
    
    # Create logs directory
    logs_dir = Path("logs")
    logs_dir.mkdir(exist_ok=True)
    
    # Path to shared drive monitoring log
    drive_log_file = logs_dir / "drive_monitoring.json"
    
    # Clear previous simulation data
    if drive_log_file.exists():
        drive_log_file.unlink()
    
    print("✅ Log file initialized\n")
    time.sleep(1)
    
    # Scenario 1: Normal USB with allowed transfers
    print("="*80)
    print("SCENARIO 1: Normal USB Drive - Files Allowed")
    print("="*80)
    
    print(f"🔌 Connected: E: 'My USB Drive' (32 GB)")
    time.sleep(2)
    
    # Simulate allowed transfers
    allowed_files = [
        ("presentation.pptx", 12*1024*1024, "Normal presentation file"),
        ("report.pdf", 2*1024*1024, "Sales report"),
        ("photo.jpg", 5*1024*1024, "Vacation photo"),
    ]
    
    for filename, size, desc in allowed_files:
        print(f"📁 Transferring: {filename} ({size//1024//1024} MB) - {desc}")
        
        transfer_data = {
            "timestamp": datetime.now().isoformat(),
            "drive_letter": "E:",
            "file_path": f"E:\\backup\\{filename}",
            "file_size": size,
            "operation": "WRITE",
            "status": "ALLOWED",
            "user": os.getenv('USERNAME', 'test_user'),
            "reason": "Transfer allowed - no sensitive data",
            "sensitive_data_found": False,
            "policy_applied": "Monitoring"
        }
        
        add_transfer_event(drive_log_file, transfer_data)
        print(f"   ✅ ALLOWED\n")
        time.sleep(2)
    
    print(f"🔌 Disconnected: E:\n")
    time.sleep(3)
    
    # Scenario 2: USB with sensitive data - BLOCKED
    print("="*80)
    print("SCENARIO 2: Sensitive Data Transfer - BLOCKED")
    print("="*80)
    
    print(f"🔌 Connected: F: 'External Backup' (1 TB)")
    time.sleep(2)
    
    # Simulate BLOCKED transfers
    blocked_files = [
        ("payroll_2025.xlsx", 5*1024*1024, "Contains SSN: 123-45-6789, Salary data"),
        ("customer_cc.csv", 3*1024*1024, "Contains credit card: 4532-1234-5678-9010"),
        ("passwords.txt", 50*1024, "Contains API keys and passwords"),
    ]
    
    for filename, size, desc in blocked_files:
        size_str = f"{size//1024//1024} MB" if size > 1024*1024 else f"{size//1024} KB"
        print(f"📁 Transferring: {filename} ({size_str}) - {desc}")
        
        transfer_data = {
            "timestamp": datetime.now().isoformat(),
            "drive_letter": "F:",
            "file_path": f"F:\\backup\\{filename}",
            "file_size": size,
            "operation": "WRITE",
            "status": "BLOCKED",
            "user": os.getenv('USERNAME', 'test_user'),
            "reason": "File contains sensitive data - transfer blocked",
            "sensitive_data_found": True,
            "policy_applied": "Block Sensitive Data"
        }
        
        add_transfer_event(drive_log_file, transfer_data)
        print(f"   🚫 BLOCKED - Sensitive data detected!\n")
        time.sleep(2)
    
    print(f"🔌 Disconnected: F:\n")
    time.sleep(3)
    
    # Scenario 3: Large files
    print("="*80)
    print("SCENARIO 3: Large File Transfer")
    print("="*80)
    
    print(f"🔌 Connected: G: 'Backup USB' (128 GB)")
    time.sleep(2)
    
    large_files = [
        ("database_backup.sql", 500*1024*1024, "BLOCKED", "File size exceeds 100 MB limit", True),
        ("small_backup.zip", 50*1024*1024, "ALLOWED", "Within size limit", False),
    ]
    
    for filename, size, status, reason, is_blocked in large_files:
        print(f"📁 Transferring: {filename} ({size//1024//1024} MB)")
        
        transfer_data = {
            "timestamp": datetime.now().isoformat(),
            "drive_letter": "G:",
            "file_path": f"G:\\backups\\{filename}",
            "file_size": size,
            "operation": "WRITE",
            "status": status,
            "user": os.getenv('USERNAME', 'test_user'),
            "reason": reason,
            "sensitive_data_found": False,
            "policy_applied": "Block Sensitive Data"
        }
        
        add_transfer_event(drive_log_file, transfer_data)
        
        if is_blocked:
            print(f"   🚫 BLOCKED - {reason}\n")
        else:
            print(f"   ✅ ALLOWED - {reason}\n")
        
        time.sleep(2)
    
    print(f"🔌 Disconnected: G:\n")
    time.sleep(2)
    
    # Final statistics
    print("="*80)
    print("📊 SIMULATION COMPLETE - STATISTICS")
    print("="*80)
    
    # Read final statistics
    with open(drive_log_file, 'r') as f:
        final_data = json.load(f)
    
    stats = final_data.get("statistics", {})
    print(f"\n✅ Total Transfers: {stats.get('total_transfers', 0)}")
    print(f"📊 Transfers Allowed: {stats.get('transfers_allowed', 0)}")
    print(f"🚫 Transfers Blocked: {stats.get('transfers_blocked', 0)}")
    print(f"⚠️  Sensitive Files: {stats.get('sensitive_files_detected', 0)}")
    
    print("\n" + "="*80)
    print("✅ SIMULATION FINISHED!")
    print("="*80)
    print("\n💡 CHECK THE DASHBOARD:")
    print("   → 'External Drives' tab shows all transfer events")
    print("   → 'Overview' tab shows critical alerts")
    print("   → Events are stored in: logs/drive_monitoring.json")
    print("\n⚠️  NOTE: Dashboard must have drive monitoring update enabled")
    print("         Check update_drive_data() method reads this file")
    print("\n")


if __name__ == "__main__":
    print("\n" + "="*80)
    print("🔌 SIMPLE USB DRIVE SIMULATION")
    print("="*80)
    print("\n📋 WHAT THIS DOES:")
    print("   • Simulates 3 USB drive connections")
    print("   • Creates 8 file transfer events")
    print("   • Writes to logs/drive_monitoring.json")
    print("   • Dashboard reads from this file")
    print("\n🎯 NO PHYSICAL USB NEEDED - All simulated!")
    print("\n💡 SETUP:")
    print("   1. Dashboard should be running")
    print("   2. Monitoring should be active")
    print("   3. This script creates events in shared log")
    print("\n" + "="*80 + "\n")
    
    input("Press ENTER to start simulation...")
    
    simulate_usb_events()
