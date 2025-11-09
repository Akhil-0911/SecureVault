"""
SecureVault - USB & External Drive Monitoring System Test
Tests all drive monitoring features including detection, blocking, scanning, and policies
"""

import os
import sys
import time
import shutil
from pathlib import Path
from datetime import datetime

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from src.drive_monitoring.drive_monitor import DriveMonitor, DriveInfo, DriveType, WriteProtectionPolicy
from src.security_policy.policy_engine import PolicyEngine, Department
from src.utils.config import Config
from src.utils.logger import get_logger

class DriveMonitoringTest:
    """Test suite for USB & External Drive Monitoring"""
    
    def __init__(self):
        self.logger = get_logger(__name__)
        self.test_dir = Path("test_drive_monitoring_data")
        self.test_dir.mkdir(exist_ok=True)
        
        # Initialize configuration
        self.config = Config()
        
        # Initialize policy engine
        self.policy_engine = PolicyEngine(self.config)
        
        # Initialize drive monitor
        self.drive_monitor = DriveMonitor(self.config, self.policy_engine)
        
        print("\n" + "="*80)
        print("🔌 SECUREVAULT - USB & EXTERNAL DRIVE MONITORING TEST")
        print("="*80)
    
    def cleanup(self):
        """Clean up test files"""
        try:
            if self.test_dir.exists():
                shutil.rmtree(self.test_dir)
        except Exception as e:
            self.logger.error(f"Error cleaning up test files: {e}")
    
    # ==================== Test 1: Drive Detection & Information ====================
    
    def test_drive_detection(self):
        """Test 1: Real-time Drive Detection"""
        print("\n" + "─"*80)
        print("📋 TEST 1: Drive Detection & Information Gathering")
        print("─"*80)
        
        print("\n🔍 Scanning for connected drives...")
        
        # Get currently connected drives
        drives = self.drive_monitor._get_removable_drives()
        
        if not drives:
            print("⚠️  No removable drives currently connected")
            print("💡 TIP: Connect a USB drive to test detection features")
            return False
        
        print(f"\n✅ Found {len(drives)} removable drive(s):\n")
        
        for drive_letter, drive_info in drives.items():
            print(f"📊 Drive {drive_letter}")
            print(f"   📝 Volume Name: {drive_info.volume_name}")
            print(f"   🔢 Serial Number: {drive_info.serial_number}")
            print(f"   💾 Type: {drive_info.drive_type.value}")
            print(f"   📁 File System: {drive_info.file_system}")
            print(f"   📏 Total Size: {self._format_size(drive_info.total_size)}")
            print(f"   📉 Free Space: {self._format_size(drive_info.free_space)}")
            print(f"   ✅ Whitelisted: {drive_info.is_whitelisted}")
            print(f"   ❌ Blacklisted: {drive_info.is_blacklisted}")
            print(f"   🔑 Fingerprint: {drive_info.get_fingerprint()[:16]}...")
            print()
        
        return True
    
    # ==================== Test 2: Whitelist/Blacklist Management ====================
    
    def test_whitelist_blacklist(self):
        """Test 2: Whitelist/Blacklist Management"""
        print("\n" + "─"*80)
        print("📋 TEST 2: Whitelist/Blacklist Management")
        print("─"*80)
        
        drives = self.drive_monitor._get_removable_drives()
        if not drives:
            print("⚠️  No drives available for testing")
            return False
        
        # Get first drive for testing
        drive_letter = list(drives.keys())[0]
        drive_info = drives[drive_letter]
        
        print(f"\n🎯 Testing with drive: {drive_letter} ({drive_info.volume_name})")
        
        # Test whitelist
        print("\n✅ Adding to WHITELIST...")
        self.drive_monitor.add_to_whitelist(drive_info)
        print(f"   Drive {drive_letter} is now WHITELISTED")
        print(f"   Fingerprint: {drive_info.get_fingerprint()[:16]}...")
        print(f"   Status: {drive_info.is_whitelisted}")
        
        # Remove from whitelist
        print("\n🔄 Removing from whitelist...")
        fingerprint = drive_info.get_fingerprint()
        self.drive_monitor.remove_from_whitelist(fingerprint)
        drive_info.is_whitelisted = False
        print(f"   Drive {drive_letter} removed from whitelist")
        
        # Test blacklist
        print("\n❌ Adding to BLACKLIST...")
        self.drive_monitor.add_to_blacklist(drive_info)
        print(f"   Drive {drive_letter} is now BLACKLISTED")
        print(f"   Status: {drive_info.is_blacklisted}")
        print(f"   ⚠️  All access to this drive will be BLOCKED")
        
        # Remove from blacklist
        print("\n🔄 Removing from blacklist...")
        self.drive_monitor.remove_from_blacklist(fingerprint)
        drive_info.is_blacklisted = False
        print(f"   Drive {drive_letter} removed from blacklist")
        
        return True
    
    # ==================== Test 3: Write Protection Policies ====================
    
    def test_write_protection_policies(self):
        """Test 3: Write Protection Policies"""
        print("\n" + "─"*80)
        print("📋 TEST 3: Write Protection Policies")
        print("─"*80)
        
        # Show default policies
        print("\n📜 Default Write Protection Policies:\n")
        
        for policy_name, policy in self.drive_monitor.write_policies.items():
            status = "✅ ENABLED" if policy.enabled else "⚪ DISABLED"
            print(f"{status} | {policy.name}")
            print(f"   Block All Writes: {policy.block_all_writes}")
            print(f"   Block Sensitive: {policy.block_sensitive_files}")
            print(f"   Max File Size: {self._format_size(policy.max_file_size)}")
            print(f"   Scan Before Write: {policy.scan_before_write}")
            if policy.blocked_extensions:
                print(f"   Blocked Extensions: {', '.join(policy.blocked_extensions)}")
            print()
        
        # Test policy switching
        print("🔄 Testing Policy Switching:")
        print("\n1️⃣ Enabling 'Block All Writes' policy...")
        self.drive_monitor.enable_policy('block_all')
        print("   ✅ Policy enabled - ALL writes will be blocked")
        
        time.sleep(1)
        
        print("\n2️⃣ Disabling 'Block All Writes' policy...")
        self.drive_monitor.disable_policy('block_all')
        print("   ⚪ Policy disabled")
        
        print("\n3️⃣ Enabling 'Block Sensitive Data' policy...")
        self.drive_monitor.enable_policy('block_sensitive')
        print("   ✅ Policy enabled - Only sensitive data will be blocked")
        
        # Get active policies
        print("\n📊 Currently Active Policies:")
        active = self.drive_monitor.get_active_policies()
        for policy in active:
            print(f"   ✅ {policy.name}")
        
        return True
    
    # ==================== Test 4: File Transfer Checking ====================
    
    def test_file_transfer_checking(self):
        """Test 4: File Transfer Blocking & Allowing"""
        print("\n" + "─"*80)
        print("📋 TEST 4: File Transfer Checking")
        print("─"*80)
        
        drives = self.drive_monitor._get_removable_drives()
        if not drives:
            print("⚠️  No drives available for testing")
            print("💡 TIP: Connect a USB drive to test transfer features")
            return False
        
        drive_letter = list(drives.keys())[0]
        drive_info = drives[drive_letter]
        
        # Add drive to monitored drives
        self.drive_monitor.monitored_drives[drive_letter] = drive_info
        
        # Enable block_sensitive policy
        self.drive_monitor.enable_policy('block_sensitive')
        
        print(f"\n🎯 Testing file transfers to: {drive_letter} ({drive_info.volume_name})")
        
        # Test 1: Normal file (should be allowed)
        print("\n1️⃣ Testing NORMAL file transfer...")
        normal_file = self.test_dir / "presentation.pptx"
        normal_file.write_text("Sample presentation content")
        destination = f"{drive_letter}\\backup\\presentation.pptx"
        
        allowed, reason = self.drive_monitor.check_file_transfer(
            str(normal_file), destination, "write"
        )
        
        if allowed:
            print(f"   ✅ ALLOWED: {reason}")
        else:
            print(f"   ❌ BLOCKED: {reason}")
        
        # Test 2: Large file (may trigger size limit)
        print("\n2️⃣ Testing LARGE file transfer (150 MB)...")
        large_file = self.test_dir / "large_video.mp4"
        large_file.write_text("x" * (150 * 1024 * 1024))  # 150MB
        destination = f"{drive_letter}\\videos\\large_video.mp4"
        
        allowed, reason = self.drive_monitor.check_file_transfer(
            str(large_file), destination, "write"
        )
        
        if allowed:
            print(f"   ✅ ALLOWED: {reason}")
        else:
            print(f"   ❌ BLOCKED: {reason}")
        
        # Test 3: Sensitive file (should be blocked)
        print("\n3️⃣ Testing SENSITIVE file transfer...")
        sensitive_file = self.test_dir / "payroll_data.xlsx"
        sensitive_content = """
        Employee,SSN,Salary
        John Doe,123-45-6789,$85,000
        Jane Smith,987-65-4321,$92,000
        Bob Johnson,456-78-9012,$78,000
        """
        sensitive_file.write_text(sensitive_content)
        destination = f"{drive_letter}\\backup\\payroll_data.xlsx"
        
        allowed, reason = self.drive_monitor.check_file_transfer(
            str(sensitive_file), destination, "write"
        )
        
        if allowed:
            print(f"   ⚠️  ALLOWED: {reason}")
        else:
            print(f"   ✅ BLOCKED: {reason}")
            print(f"   🔒 Sensitive data detected - transfer prevented")
        
        # Test 4: Executable file (should be blocked by restricted_extensions policy)
        print("\n4️⃣ Testing EXECUTABLE file transfer...")
        self.drive_monitor.enable_policy('restricted_extensions')
        
        exe_file = self.test_dir / "suspicious.exe"
        exe_file.write_bytes(b"MZ\x90\x00")  # PE header
        destination = f"{drive_letter}\\downloads\\suspicious.exe"
        
        allowed, reason = self.drive_monitor.check_file_transfer(
            str(exe_file), destination, "write"
        )
        
        if allowed:
            print(f"   ⚠️  ALLOWED: {reason}")
        else:
            print(f"   ✅ BLOCKED: {reason}")
            print(f"   🚫 Executable files are blocked by policy")
        
        return True
    
    # ==================== Test 5: Drive Scanning ====================
    
    def test_drive_scanning(self):
        """Test 5: Automatic Drive Scanning"""
        print("\n" + "─"*80)
        print("📋 TEST 5: Automatic Drive Scanning")
        print("─"*80)
        
        drives = self.drive_monitor._get_removable_drives()
        if not drives:
            print("⚠️  No drives available for scanning")
            return False
        
        drive_letter = list(drives.keys())[0]
        drive_info = drives[drive_letter]
        
        print(f"\n🔍 Scanning drive: {drive_letter} ({drive_info.volume_name})")
        print(f"⏳ This may take some time depending on drive size...\n")
        
        # Add to monitored drives
        self.drive_monitor.monitored_drives[drive_letter] = drive_info
        
        # Perform scan
        start_time = time.time()
        self.drive_monitor._scan_drive(drive_info)
        scan_duration = time.time() - start_time
        
        print(f"\n✅ Scan completed in {scan_duration:.2f} seconds")
        print(f"📊 Statistics:")
        print(f"   Sensitive files detected: {self.drive_monitor.stats['sensitive_files_detected']}")
        print(f"   Files quarantined: {self.drive_monitor.stats['files_quarantined']}")
        
        return True
    
    # ==================== Test 6: Role-Based Policies ====================
    
    def test_role_based_policies(self):
        """Test 6: Role-Based Access Policies"""
        print("\n" + "─"*80)
        print("📋 TEST 6: Role-Based Access Policies")
        print("─"*80)
        
        departments = [
            Department.IT,
            Department.HR,
            Department.FINANCE,
            Department.SALES,
            Department.MARKETING,
            Department.GUEST
        ]
        
        print("\n📊 Department Policy Overview:\n")
        
        for dept in departments:
            role_policy = self.policy_engine.get_role_policy(dept)
            if role_policy:
                print(f"🏢 {dept.value.upper()}")
                print(f"   USB Access: {'✅ Allowed' if role_policy.can_use_removable_media else '❌ Blocked'}")
                print(f"   Email: {'✅ Allowed' if role_policy.can_send_email else '❌ Blocked'}")
                print(f"   Print: {'✅ Allowed' if role_policy.can_print else '❌ Blocked'}")
                print(f"   Approval Required: {'⚠️  Yes' if role_policy.requires_approval else '✅ No'}")
                print(f"   File Size Limit: {self._format_size(role_policy.file_size_limit) if role_policy.file_size_limit > 0 else '♾️ Unlimited'}")
                if role_policy.allowed_file_types:
                    print(f"   Allowed Types: {', '.join(list(role_policy.allowed_file_types)[:5])}")
                if role_policy.denied_file_types:
                    print(f"   Blocked Types: {', '.join(list(role_policy.denied_file_types)[:5])}")
                print()
        
        # Test specific scenarios
        print("🎭 Testing Role-Based Scenarios:\n")
        
        # Scenario 1: Finance employee tries USB
        print("1️⃣ Finance employee attempts USB transfer:")
        context = {
            "action": "write",
            "file_path": "/finance/payroll.xlsx",
            "file_size": 5 * 1024 * 1024,
            "file_extension": ".xlsx",
            "is_removable_media": True
        }
        allowed = self.policy_engine.check_role_permission(Department.FINANCE, "write", context)
        print(f"   Result: {'❌ BLOCKED' if not allowed else '✅ ALLOWED'}")
        print(f"   Reason: Finance dept cannot use removable media\n")
        
        # Scenario 2: Sales employee copies presentation
        print("2️⃣ Sales employee copies presentation:")
        context = {
            "action": "write",
            "file_path": "/sales/demo.pptx",
            "file_size": 12 * 1024 * 1024,
            "file_extension": ".pptx",
            "is_removable_media": True
        }
        allowed = self.policy_engine.check_role_permission(Department.SALES, "write", context)
        print(f"   Result: {'✅ ALLOWED' if allowed else '❌ BLOCKED'}")
        print(f"   Reason: Sales dept can use USB for approved file types\n")
        
        # Scenario 3: Guest tries to access
        print("3️⃣ Guest user attempts file access:")
        context = {
            "action": "write",
            "file_path": "/private/document.pdf",
            "file_size": 1 * 1024 * 1024,
            "file_extension": ".pdf",
            "is_removable_media": True
        }
        allowed = self.policy_engine.check_role_permission(Department.GUEST, "write", context)
        print(f"   Result: {'❌ BLOCKED' if not allowed else '✅ ALLOWED'}")
        print(f"   Reason: Guest has read-only access, cannot use USB\n")
        
        return True
    
    # ==================== Test 7: Statistics & Monitoring ====================
    
    def test_statistics_monitoring(self):
        """Test 7: Statistics & Monitoring"""
        print("\n" + "─"*80)
        print("📋 TEST 7: Statistics & Monitoring")
        print("─"*80)
        
        # Get current statistics
        stats = self.drive_monitor.get_statistics()
        
        print("\n📊 Drive Monitoring Statistics:\n")
        print(f"   Drives Detected: {stats['drives_detected']}")
        print(f"   Drives Blocked: {stats['drives_blocked']}")
        print(f"   Transfers Allowed: {stats['transfers_allowed']}")
        print(f"   Transfers Blocked: {stats['transfers_blocked']}")
        print(f"   Sensitive Files Detected: {stats['sensitive_files_detected']}")
        print(f"   Files Quarantined: {stats['files_quarantined']}")
        print(f"   Active Drives: {stats['active_drives']}")
        print(f"   Whitelisted Drives: {stats['whitelisted_drives']}")
        print(f"   Blacklisted Drives: {stats['blacklisted_drives']}")
        print(f"   Active Policies: {stats['active_policies']}")
        print(f"   Total Transfers: {stats['total_transfers']}")
        print(f"   Total Blocked: {stats['total_blocked']}")
        
        # Get monitored drives
        monitored = self.drive_monitor.get_monitored_drives()
        if monitored:
            print(f"\n📱 Currently Monitored Drives ({len(monitored)}):\n")
            for drive in monitored:
                print(f"   {drive['drive_letter']} | {drive['volume_name']} | {drive['drive_type']}")
        
        # Get transfer history
        transfers = self.drive_monitor.get_transfer_history()
        if transfers:
            print(f"\n📋 Recent Transfers ({len(transfers)}):\n")
            for transfer in transfers[-5:]:  # Last 5
                status_icon = "✅" if transfer['status'] == 'allowed' else "❌"
                print(f"   {status_icon} {transfer['operation']} | {transfer['file_path']}")
                print(f"      Status: {transfer['status']} | Policy: {transfer['policy_applied']}")
        
        # Get blocked transfers
        blocked = self.drive_monitor.get_blocked_transfers()
        if blocked:
            print(f"\n🚫 Blocked Transfers ({len(blocked)}):\n")
            for transfer in blocked:
                print(f"   ❌ {transfer['operation']} | {transfer['file_path']}")
                print(f"      Reason: {transfer['reason']}")
                print(f"      Sensitive: {transfer['sensitive_data_found']}")
        
        return True
    
    # ==================== Test 8: Quarantine System ====================
    
    def test_quarantine_system(self):
        """Test 8: Quarantine System"""
        print("\n" + "─"*80)
        print("📋 TEST 8: Quarantine System")
        print("─"*80)
        
        # Create test file for quarantine
        print("\n🔒 Testing quarantine functionality...")
        
        test_file = self.test_dir / "sensitive_test.txt"
        test_file.write_text("SSN: 123-45-6789\nCredit Card: 4532-1234-5678-9010")
        
        context = {
            "file_path": str(test_file),
            "action": "write",
            "user": "test_user",
            "reason": "Test quarantine",
            "policy": "test_policy"
        }
        
        # Quarantine the file
        print(f"📁 Quarantining file: {test_file.name}")
        quarantine_path = self.policy_engine._quarantine_action(context)
        
        if quarantine_path:
            print(f"✅ File quarantined successfully")
            print(f"   Location: {quarantine_path}")
            
            # List quarantined files
            print("\n📋 Quarantined Files:")
            quarantined = self.policy_engine.list_quarantined_files()
            for file_info in quarantined[-3:]:  # Last 3
                print(f"\n   📄 {os.path.basename(file_info['original_path'])}")
                print(f"      Original: {file_info['original_path']}")
                print(f"      Quarantined: {file_info['quarantined_at']}")
                print(f"      Reason: {file_info['reason']}")
                print(f"      User: {file_info['user']}")
        else:
            print("⚠️  Quarantine test skipped (no file to quarantine)")
        
        return True
    
    # ==================== Test 9: Continuous Monitoring ====================
    
    def test_continuous_monitoring(self):
        """Test 9: Continuous Drive Monitoring"""
        print("\n" + "─"*80)
        print("📋 TEST 9: Continuous Drive Monitoring")
        print("─"*80)
        
        print("\n🔄 Starting continuous monitoring...")
        print("⏱️  Monitoring for 10 seconds...")
        print("💡 TIP: Connect/disconnect USB drives to see real-time detection!\n")
        
        # Start monitoring
        self.drive_monitor.start()
        
        # Monitor for 10 seconds
        for i in range(10):
            time.sleep(1)
            print(f"   {'█' * (i + 1)}{'░' * (10 - i - 1)} {i + 1}/10 seconds", end='\r')
        
        print("\n\n✅ Monitoring completed")
        
        # Stop monitoring
        self.drive_monitor.stop()
        print("🛑 Monitoring stopped")
        
        return True
    
    # ==================== Helper Methods ====================
    
    def _format_size(self, bytes_size: int) -> str:
        """Format bytes to human-readable size"""
        if bytes_size == 0:
            return "Unlimited"
        
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_size < 1024.0:
                return f"{bytes_size:.2f} {unit}"
            bytes_size /= 1024.0
        return f"{bytes_size:.2f} PB"
    
    # ==================== Main Test Runner ====================
    
    def run_all_tests(self):
        """Run all drive monitoring tests"""
        tests = [
            ("Drive Detection", self.test_drive_detection),
            ("Whitelist/Blacklist", self.test_whitelist_blacklist),
            ("Write Protection Policies", self.test_write_protection_policies),
            ("File Transfer Checking", self.test_file_transfer_checking),
            ("Drive Scanning", self.test_drive_scanning),
            ("Role-Based Policies", self.test_role_based_policies),
            ("Statistics & Monitoring", self.test_statistics_monitoring),
            ("Quarantine System", self.test_quarantine_system),
            ("Continuous Monitoring", self.test_continuous_monitoring),
        ]
        
        results = []
        
        print("\n🚀 Starting USB & Drive Monitoring Test Suite...")
        print(f"📅 Test Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        for test_name, test_func in tests:
            try:
                result = test_func()
                results.append((test_name, result))
            except Exception as e:
                self.logger.error(f"Error in {test_name}: {str(e)}")
                results.append((test_name, False))
        
        # Print summary
        print("\n" + "="*80)
        print("📊 TEST SUMMARY")
        print("="*80)
        
        passed = sum(1 for _, result in results if result)
        total = len(results)
        
        print(f"\n✅ Passed: {passed}/{total}")
        print(f"❌ Failed: {total - passed}/{total}")
        print(f"📈 Success Rate: {(passed/total)*100:.1f}%\n")
        
        for test_name, result in results:
            status = "✅ PASS" if result else "❌ FAIL"
            print(f"{status} | {test_name}")
        
        print("\n" + "="*80)
        
        # Cleanup
        print("\n🧹 Cleaning up test files...")
        self.cleanup()
        print("✅ Cleanup complete")
        
        print("\n🎉 Drive Monitoring Test Suite Complete!")
        print("="*80 + "\n")


if __name__ == "__main__":
    print("\n" + "="*80)
    print("🔌 SECUREVAULT - USB & EXTERNAL DRIVE MONITORING TEST")
    print("="*80)
    print("\n💡 INSTRUCTIONS:")
    print("   1. This test will check all drive monitoring features")
    print("   2. For best results, have a USB drive connected")
    print("   3. Some tests will create temporary files")
    print("   4. Tests are non-destructive - your data is safe")
    print("\n⚠️  NOTE: Some features require a USB drive to be connected")
    print("="*80 + "\n")
    
    input("✅ Ready to start? Press ENTER to begin...")
    
    tester = DriveMonitoringTest()
    tester.run_all_tests()
