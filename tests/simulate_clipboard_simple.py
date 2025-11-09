"""
Simple Clipboard Monitoring Test
Works with running dashboard to generate clipboard events
"""

import pyperclip
import time

def print_header(text):
    print("\n" + "="*80)
    print(f"  {text}")
    print("="*80)

def copy_to_clipboard(content, description):
    """Copy content to clipboard and wait for dashboard to detect"""
    print(f"\n📋 {description}")
    print(f"   Content: {content[:60]}..." if len(content) > 60 else f"   Content: {content}")
    
    try:
        pyperclip.copy(content)
        print(f"   ✅ Copied to clipboard")
        time.sleep(3)  # Give dashboard time to detect (it polls every 1 second)
    except Exception as e:
        print(f"   ❌ Error: {e}")

def main():
    print_header("🛡️  CLIPBOARD MONITORING TEST - Dashboard Integration")
    
    print("\n⚠️  IMPORTANT:")
    print("   1. Dashboard MUST be running: .venv\\Scripts\\python.exe -m src.main")
    print("   2. Click 'START MONITORING' button in dashboard")
    print("   3. Keep dashboard window open")
    print("   4. Watch 'Clipboard Monitoring' tab for events")
    
    input("\n✅ Press ENTER when dashboard is running and monitoring is started...")
    
    print_header("GENERATING CLIPBOARD EVENTS")
    print("\n💡 Each clipboard copy creates an event visible in dashboard")
    print("   Watch the 'Clipboard Monitoring' tab in real-time!")
    
    time.sleep(2)
    
    # Test cases - more simple and direct
    test_cases = [
        ("Hello, this is a test message.", "Test 1: Normal Text"),
        ("Meeting at 10 AM tomorrow", "Test 2: Business Message"),
        ("Employee SSN: 123-45-6789", "Test 3: SSN (should BLOCK)"),
        ("Credit Card: 4532-1234-5678-9010", "Test 4: Credit Card (should BLOCK)"),
        ("Password: MySecret123!", "Test 5: Password (should ALERT)"),
        ("Aadhaar: 1234-5678-9012", "Test 6: Aadhaar Number (should BLOCK)"),
        ("PAN Card: ABCDE1234F", "Test 7: PAN Card (should BLOCK)"),
        ("API_KEY=sk_live_51HxYz", "Test 8: API Key (should ALERT)"),
        ("SSN: 987-65-4321, Card: 5425-2334-3010-9903", "Test 9: Multiple Sensitive (should BLOCK)"),
        ("Normal project update email", "Test 10: Safe Content"),
        ("Confidential HR Record SSN: 555-44-3333", "Test 11: HR Data (should BLOCK)"),
        ("Payment details: 4111111111111111", "Test 12: Card Digits (should BLOCK)"),
        ("User credentials: admin/pass123", "Test 13: Credentials (should ALERT)"),
        ("Internal document - no sensitive data", "Test 14: Safe Document"),
        ("Customer Aadhaar: 9999-8888-7777", "Test 15: Customer KYC (should BLOCK)"),
    ]
    
    print(f"\n🔄 Copying {len(test_cases)} items to clipboard...")
    print("   Each copy will appear in dashboard within 3 seconds\n")
    
    for i, (content, description) in enumerate(test_cases, 1):
        print(f"\n{'='*80}")
        print(f"CLIPBOARD EVENT {i}/{len(test_cases)}")
        copy_to_clipboard(content, description)
    
    print_header("✅ ALL CLIPBOARD EVENTS GENERATED")
    
    print(f"\n📊 Summary:")
    print(f"   • {len(test_cases)} clipboard copy operations performed")
    print(f"   • Dashboard should show all events in 'Clipboard Monitoring' tab")
    print(f"   • Critical events should appear in 'Dashboard' overview tab")
    
    print(f"\n🎯 NEXT STEPS:")
    print(f"   1. Check dashboard 'Clipboard Monitoring' tab")
    print(f"   2. Verify you see {len(test_cases)} events")
    print(f"   3. Check which ones were BLOCKED vs ALERT")
    print(f"   4. Review patterns detected for each event")
    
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
