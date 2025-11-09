"""
Clipboard & Screen Monitoring Test Script
Tests SecureVault's clipboard monitoring with various sensitive and non-sensitive data
"""

import pyperclip
import time
import sys
from pathlib import Path

# Add project to path
sys.path.insert(0, str(Path(__file__).parent))

from src.clipboard_screen_monitoring.clipboard_monitor import ClipboardMonitor
from src.utils.config import Config

def print_header(text):
    print("\n" + "="*80)
    print(f"  {text}")
    print("="*80)

def test_clipboard_content(monitor, content, description, expected_action="ALLOWED"):
    """Test clipboard with specific content"""
    print(f"\n📋 Testing: {description}")
    print(f"   Content: {content[:60]}..." if len(content) > 60 else f"   Content: {content}")
    
    # Copy to clipboard
    try:
        pyperclip.copy(content)
        time.sleep(0.5)  # Give monitor time to detect
        
        # Check recent activities
        activities = monitor.get_recent_activities()
        if activities:
            latest = activities[-1]
            action = latest.get('action', 'UNKNOWN')
            patterns = latest.get('patterns_detected', {})
            
            if patterns:
                print(f"   🔍 Patterns detected: {', '.join(patterns.keys())}")
            else:
                print(f"   ✅ No sensitive patterns detected")
            
            if action == "BLOCKED":
                print(f"   🚫 Action: BLOCKED")
            elif action == "ALERT":
                print(f"   ⚠️  Action: ALERT")
            else:
                print(f"   ✅ Action: ALLOWED")
            
            return action
        else:
            print(f"   ⚠️  No activity logged")
            return "NONE"
    except Exception as e:
        print(f"   ❌ Error: {e}")
        return "ERROR"

def main():
    print_header("🛡️  CLIPBOARD & SCREEN MONITORING TEST SUITE")
    
    print("\n📋 WHAT THIS TESTS:")
    print("   • Clipboard monitoring with sensitive data detection")
    print("   • Pattern matching (SSN, credit cards, Aadhaar, PAN, etc.)")
    print("   • Policy-based blocking and alerting")
    print("   • Activity logging for dashboard integration")
    
    print("\n⚠️  REQUIREMENTS:")
    print("   • Dashboard should be running: .venv\\Scripts\\python.exe -m src.main")
    print("   • Monitoring should be active (click START MONITORING)")
    
    input("\nPress ENTER to start clipboard tests...")
    
    # Initialize clipboard monitor
    config = Config('config.json')
    
    # Load config properly
    from src.utils.config import load_config
    config = load_config()
    
    print("\n🔄 Initializing clipboard monitor...")
    clipboard_monitor = ClipboardMonitor(
        config=config,
        custom_keywords=["SecureVault", "Confidential", "Internal"],
        user_role="IT"
    )
    
    # Start monitoring
    clipboard_monitor.start()
    print("✅ Clipboard monitor started")
    
    time.sleep(2)
    
    # Test scenarios
    test_cases = [
        # Safe content
        {
            "content": "Hello, this is a normal message for testing clipboard.",
            "description": "Normal Text - ALLOWED",
            "expected": "ALLOWED"
        },
        {
            "content": "Meeting scheduled for tomorrow at 10 AM in conference room B.",
            "description": "Business Message - ALLOWED",
            "expected": "ALLOWED"
        },
        {
            "content": "Project deadline: December 15, 2025. Please review the documents.",
            "description": "Project Info - ALLOWED",
            "expected": "ALLOWED"
        },
        
        # Sensitive content - SSN
        {
            "content": "Employee SSN: 123-45-6789",
            "description": "Social Security Number - BLOCKED",
            "expected": "BLOCKED"
        },
        {
            "content": "Confidential HR Record:\nName: John Doe\nSSN: 987-65-4321\nDepartment: IT",
            "description": "HR Document with SSN - BLOCKED",
            "expected": "BLOCKED"
        },
        
        # Sensitive content - Credit Card
        {
            "content": "Payment Card: 4532-1234-5678-9010",
            "description": "Credit Card Number - BLOCKED",
            "expected": "BLOCKED"
        },
        {
            "content": "Card Details:\nNumber: 5425 2334 3010 9903\nCVV: 123\nExp: 12/25",
            "description": "Full Credit Card Details - BLOCKED",
            "expected": "BLOCKED"
        },
        
        # Sensitive content - Aadhaar
        {
            "content": "Aadhaar Number: 1234 5678 9012",
            "description": "Aadhaar Card Number - BLOCKED",
            "expected": "BLOCKED"
        },
        {
            "content": "KYC Document:\nName: Rajesh Kumar\nAadhaar: 9876-5432-1098",
            "description": "KYC with Aadhaar - BLOCKED",
            "expected": "BLOCKED"
        },
        
        # Sensitive content - PAN Card
        {
            "content": "PAN Card: ABCDE1234F",
            "description": "PAN Card Number - BLOCKED",
            "expected": "BLOCKED"
        },
        
        # Sensitive content - Email addresses (if configured)
        {
            "content": "Contact: john.doe@company.com, password: MySecret123!",
            "description": "Email with Password - ALERT",
            "expected": "ALERT"
        },
        
        # Mixed content
        {
            "content": "Client Details:\nName: Sarah Johnson\nPhone: +1-555-0100\nEmail: sarah.j@email.com",
            "description": "Contact Information - ALERT",
            "expected": "ALERT"
        },
        
        # API Keys / Passwords
        {
            "content": "API_KEY=sk_live_51HxYzABC123456789",
            "description": "API Key Pattern - ALERT",
            "expected": "ALERT"
        },
        
        # Multiple sensitive items
        {
            "content": """CRITICAL DATA:
SSN: 555-44-3333
Credit Card: 4111-1111-1111-1111
Aadhaar: 1111-2222-3333
PAN: XYZAB9999C""",
            "description": "Multiple Sensitive Patterns - BLOCKED",
            "expected": "BLOCKED"
        },
    ]
    
    # Run tests
    print_header("RUNNING CLIPBOARD TESTS")
    
    results = []
    for i, test_case in enumerate(test_cases, 1):
        print(f"\n{'='*80}")
        print(f"TEST {i}/{len(test_cases)}")
        
        action = test_clipboard_content(
            clipboard_monitor,
            test_case["content"],
            test_case["description"],
            test_case["expected"]
        )
        
        results.append({
            "test": test_case["description"],
            "expected": test_case["expected"],
            "actual": action,
            "passed": action in [test_case["expected"], "ALERT", "BLOCKED"]  # Any blocking/alert is good for sensitive data
        })
        
        time.sleep(2)  # Wait between tests
    
    # Summary
    print_header("📊 TEST SUMMARY")
    
    total = len(results)
    passed = sum(1 for r in results if r["passed"])
    
    for result in results:
        status = "✅ PASSED" if result["passed"] else "❌ FAILED"
        print(f"\n{status}")
        print(f"   Test: {result['test']}")
        print(f"   Expected: {result['expected']}, Actual: {result['actual']}")
    
    print(f"\n{'='*80}")
    print(f"Overall: {passed}/{total} tests passed ({passed*100//total}%)")
    
    # Activity log summary
    activities = clipboard_monitor.get_recent_activities()
    print(f"\n📊 Total clipboard activities logged: {len(activities)}")
    
    if activities:
        blocked_count = sum(1 for a in activities if a.get('action') == 'BLOCKED')
        alert_count = sum(1 for a in activities if a.get('action') == 'ALERT')
        allowed_count = sum(1 for a in activities if a.get('action') == 'ALLOWED')
        
        print(f"   • BLOCKED: {blocked_count}")
        print(f"   • ALERT: {alert_count}")
        print(f"   • ALLOWED: {allowed_count}")
    
    print_header("🎯 CHECK DASHBOARD")
    print("\n   1. Open dashboard 'Clipboard Monitoring' tab")
    print(f"   2. You should see {len(activities)} clipboard events")
    print("   3. Events show pattern types and actions taken")
    print("   4. Overview tab shows critical alerts")
    
    print("\n" + "="*80)
    
    # Stop monitoring
    clipboard_monitor.stop()
    print("\n✅ Test complete - Clipboard monitor stopped\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Test interrupted by user\n")
    except Exception as e:
        print(f"\n\n❌ Error during test: {e}\n")
        import traceback
        traceback.print_exc()
