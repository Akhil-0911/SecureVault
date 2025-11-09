"""
Behavioral Analysis Test - Dashboard Integration
Simulates file activities that trigger behavioral anomalies in the running dashboard
"""

import time
import os
from pathlib import Path

def print_header(text):
    print("\n" + "="*80)
    print(f"  {text}")
    print("="*80)

def create_test_files(directory, count, prefix="test_file"):
    """Create test files for simulation"""
    Path(directory).mkdir(parents=True, exist_ok=True)
    files = []
    for i in range(count):
        filepath = Path(directory) / f"{prefix}_{i+1}.txt"
        with open(filepath, 'w') as f:
            f.write(f"Test content for {prefix}_{i+1}\nSensitive data simulation")
        files.append(filepath)
    return files

def simulate_rapid_file_access():
    """Create and access many files rapidly"""
    print_header("TEST 1: RAPID FILE ACCESS")
    
    print("\n📊 Creating 15 test files and accessing them rapidly...")
    print("   The dashboard's file monitor should detect this as anomalous behavior")
    
    # Create files in monitored directory
    monitored_dir = "E:/Mini-Project/securevault-cursor/project/monitored/behavioral_test"
    files = create_test_files(monitored_dir, 15, "rapid_access")
    
    # Rapidly access (read) files
    for i, filepath in enumerate(files, 1):
        with open(filepath, 'r') as f:
            content = f.read()
        print(f"   [{i:2d}/15] Accessed: {filepath.name}")
        time.sleep(2)  # 2 seconds between accesses
    
    print("\n✅ Rapid access test complete")
    print("   Check dashboard 'Behavioral Analysis' tab for anomaly detection")
    
    return files

def simulate_mass_deletion(files):
    """Delete many files rapidly"""
    print_header("TEST 2: MASS DELETION")
    
    print("\n🗑️  Deleting 15 files rapidly...")
    print("   This should trigger 'mass deletion' anomaly")
    
    for i, filepath in enumerate(files, 1):
        if filepath.exists():
            os.remove(filepath)
            print(f"   [{i:2d}/15] Deleted: {filepath.name}")
            time.sleep(0.5)
    
    print("\n✅ Mass deletion test complete")

def simulate_data_exfiltration():
    """Simulate copying sensitive files to external location"""
    print_header("TEST 3: DATA EXFILTRATION PATTERN")
    
    print("\n💾 Simulating data copying to external location...")
    
    # Create "sensitive" files
    monitored_dir = "E:/Mini-Project/securevault-cursor/project/monitored/sensitive_data"
    sensitive_files = create_test_files(monitored_dir, 5, "confidential")
    
    # Write sensitive-looking content
    sensitive_content = [
        "Employee SSN: 123-45-6789",
        "Credit Card: 4532-1234-5678-9010",
        "Confidential client data",
        "Proprietary source code",
        "Financial records Q4 2025"
    ]
    
    for filepath, content in zip(sensitive_files, sensitive_content):
        with open(filepath, 'w') as f:
            f.write(content)
    
    # Create "external" directory to simulate USB
    external_dir = "E:/Mini-Project/securevault-cursor/project/monitored/external_copy"
    Path(external_dir).mkdir(parents=True, exist_ok=True)
    
    # Copy files (simulating exfiltration)
    for i, filepath in enumerate(sensitive_files, 1):
        # Read source
        with open(filepath, 'r') as f:
            content = f.read()
        
        # Write to "external" location
        dest_path = Path(external_dir) / filepath.name
        with open(dest_path, 'w') as f:
            f.write(content)
        
        print(f"   [{i}/5] Copied {filepath.name} to external location")
        time.sleep(1)
    
    print("\n✅ Data exfiltration simulation complete")
    
    return sensitive_files + list(Path(external_dir).glob("*.txt"))

def cleanup_test_files(files):
    """Clean up test files"""
    print("\n🧹 Cleaning up test files...")
    for filepath in files:
        try:
            if filepath.exists():
                os.remove(filepath)
        except:
            pass
    
    # Clean up directories
    test_dirs = [
        "E:/Mini-Project/securevault-cursor/project/monitored/behavioral_test",
        "E:/Mini-Project/securevault-cursor/project/monitored/sensitive_data",
        "E:/Mini-Project/securevault-cursor/project/monitored/external_copy"
    ]
    
    for directory in test_dirs:
        try:
            path = Path(directory)
            if path.exists():
                path.rmdir()
        except:
            pass
    
    print("✅ Cleanup complete")

def main():
    print_header("🛡️  BEHAVIORAL ANALYSIS - DASHBOARD INTEGRATION TEST")
    
    print("\n⚠️  IMPORTANT REQUIREMENTS:")
    print("   1. Dashboard MUST be running: .venv\\Scripts\\python.exe -m src.main")
    print("   2. Click 'START MONITORING' button in dashboard")
    print("   3. File monitoring must be active")
    print("   4. Watch 'Behavioral Analysis' tab for anomaly detection")
    
    print("\n📋 TESTS:")
    print("   1. Rapid File Access (15 files in 30 seconds)")
    print("   2. Mass Deletion (15 files deleted rapidly)")
    print("   3. Data Exfiltration (5 sensitive files copied)")
    
    input("\n✅ Press ENTER when dashboard is running and monitoring started...")
    
    all_files = []
    
    try:
        # Run tests
        files1 = simulate_rapid_file_access()
        all_files.extend(files1)
        time.sleep(5)
        
        simulate_mass_deletion(files1)
        time.sleep(5)
        
        files2 = simulate_data_exfiltration()
        all_files.extend(files2)
        time.sleep(5)
        
        print_header("📊 TEST SUMMARY")
        print("\n✅ All behavioral tests completed!")
        print("\n🎯 RESULTS:")
        print("   • Check dashboard 'Behavioral Analysis' tab")
        print("   • Look for detected anomalies:")
        print("     - Rapid file access patterns")
        print("     - Mass deletion alerts")
        print("     - Data exfiltration warnings")
        print("   • Check 'Dashboard' overview for HIGH/CRITICAL alerts")
        print("   • Review user risk scores")
        
        input("\n\nPress ENTER to cleanup test files...")
        
    finally:
        cleanup_test_files(all_files)
    
    print("\n" + "="*80 + "\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Test interrupted\n")
    except Exception as e:
        print(f"\n\n❌ Error: {e}\n")
        import traceback
        traceback.print_exc()
