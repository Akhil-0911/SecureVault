# SecureVault - Working Test Files Summary

## ✅ All Working Test Scripts

### 1. 📧 **Email Monitoring Test**
**File:** `simulate_email_simple.py`

**Purpose:** Test email monitoring and DLP features

**What it does:**
- Simulates 10 email scenarios (3 safe, 7 with sensitive data)
- Tests SSN, credit card, Aadhaar, PAN detection
- Tests attachment scanning
- Writes events to `logs/email_monitoring.json`

**How to run:**
```powershell
.venv\Scripts\python.exe simulate_email_simple.py
```

**Expected Results:**
- ✅ 10 email events in dashboard "Email Monitoring" tab
- ✅ 3 ALLOWED, 7 BLOCKED events
- ✅ Critical alerts in "Dashboard" overview

---

### 2. 💾 **Drive/USB Monitoring Test**
**File:** `simulate_usb_simple.py`

**Purpose:** Test external drive and USB monitoring

**What it does:**
- Simulates USB drive insertions
- Tests file transfer detection
- Tests sensitive data in transferred files
- Writes events to `logs/drive_monitoring.json`

**How to run:**
```powershell
.venv\Scripts\python.exe simulate_usb_simple.py
```

**Expected Results:**
- ✅ Multiple drive events in "External Drives" tab
- ✅ Mix of ALLOWED and BLOCKED transfers
- ✅ Data size and file type tracking

---

### 3. 📋 **Clipboard Monitoring Test**
**File:** `simulate_clipboard_simple.py`

**Purpose:** Test clipboard monitoring with sensitive data detection

**What it does:**
- Copies 15 different items to clipboard
- Tests pattern detection (SSN, cards, passwords, API keys)
- Dashboard detects changes in real-time

**How to run:**
```powershell
# IMPORTANT: Dashboard must be running first!
# 1. Start: .venv\Scripts\python.exe -m src.main
# 2. Click "START MONITORING"
# 3. Then run:
.venv\Scripts\python.exe simulate_clipboard_simple.py
```

**Expected Results:**
- ✅ 15 clipboard events in "Clipboard Monitoring" tab
- ✅ Pattern detection: SSN, credit cards, passwords
- ✅ BLOCKED/ALERT actions for sensitive content

---

### 4. 🧠 **Behavioral Analysis Test**
**File:** `simulate_behavioral_logs.py`

**Purpose:** Test behavioral anomaly detection

**What it does:**
- Generates 7 different behavioral event scenarios
- Tests rapid file access, failed attempts, data exfiltration
- Writes events to `logs/behavioral_analysis.json`

**How to run:**
```powershell
.venv\Scripts\python.exe simulate_behavioral_logs.py
```

**Scenarios:**
1. Rapid File Access (85% risk score - HIGH)
2. Failed Access Pattern (75% risk - HIGH)
3. Data Exfiltration (95% risk - CRITICAL)
4. Mass Deletion (90% risk - CRITICAL)
5. Unusual Time Access (65% risk - MEDIUM)
6. Privilege Escalation (70% risk - HIGH)
7. Normal Activity (10% risk - LOW)

**Expected Results:**
- ✅ 7 behavioral events in "Behavioral Analysis" tab
- ✅ Risk scores displayed (10%-95%)
- ✅ CRITICAL/HIGH alerts in overview
- ✅ User activity tracking

---

## 🎯 Complete Test Workflow

### Step 1: Start Dashboard
```powershell
.venv\Scripts\python.exe -m src.main
```

### Step 2: Click "START MONITORING"
This activates all monitoring modules.

### Step 3: Run Test Scripts (in any order)
```powershell
# Email monitoring
.venv\Scripts\python.exe simulate_email_simple.py

# Drive monitoring
.venv\Scripts\python.exe simulate_usb_simple.py

# Clipboard monitoring (dashboard must be running)
.venv\Scripts\python.exe simulate_clipboard_simple.py

# Behavioral analysis
.venv\Scripts\python.exe simulate_behavioral_logs.py
```

### Step 4: Verify Results
Check each dashboard tab:
- **Dashboard (Overview)** - All critical alerts
- **Email Monitoring** - 10 email events
- **External Drives** - Drive transfer events
- **Clipboard Monitoring** - 15 clipboard events  
- **Behavioral Analysis** - 7 behavioral events

### Step 5: Clear Logs (Optional)
Click **"⟲ CLEAR LOGS"** button to reset all data.

---

## 📊 Expected Dashboard Results

| Tab | Events | ALLOWED | BLOCKED/ALERT | CRITICAL |
|-----|--------|---------|---------------|----------|
| Email Monitoring | 10 | 3 | 7 | 4 |
| External Drives | Multiple | Varies | Varies | 2-3 |
| Clipboard | 15 | 2-3 | 12-13 | 0 |
| Behavioral | 7 | 1 | 6 | 2 |

---

## 🗑️ Clearing Logs

### Via Dashboard
Click **"⟲ CLEAR LOGS"** button - clears:
- All table data
- `logs/email_monitoring.json`
- `logs/drive_monitoring.json`
- `logs/behavioral_analysis.json`
- In-memory activity logs

### Via Script
```powershell
.venv\Scripts\python.exe clear_email_logs.py
```

---

## 📁 Log Files Location

All JSON log files are stored in `logs/` directory:

```
logs/
├── email_monitoring.json        # Email events
├── drive_monitoring.json        # Drive/USB events
└── behavioral_analysis.json     # Behavioral anomalies
```

Each file follows the same pattern:
```json
{
  "events": [
    {
      "timestamp": "2025-11-03 14:00:00",
      "status": "BLOCKED",
      "severity": "HIGH",
      ...
    }
  ]
}
```

---

## ✅ Test File Status

| File | Status | Integration | Events Generated |
|------|--------|-------------|------------------|
| `simulate_email_simple.py` | ✅ Working | JSON Log | 10 |
| `simulate_usb_simple.py` | ✅ Working | JSON Log | Multiple |
| `simulate_clipboard_simple.py` | ✅ Working | Live Monitor | 15 |
| `simulate_behavioral_logs.py` | ✅ Working | JSON Log | 7 |

---

## 🎯 Quick Troubleshooting

### Behavioral events not showing?
1. ✅ Run `simulate_behavioral_logs.py` to generate events
2. ✅ Check `logs/behavioral_analysis.json` exists
3. ✅ Dashboard monitoring must be STARTED
4. ✅ Wait 1-2 seconds for automatic update
5. ✅ Check terminal for "Loading behavioral events" message

### Clipboard events not showing?
1. ✅ Dashboard must be running FIRST
2. ✅ Click "START MONITORING" before running script
3. ✅ Clipboard monitor updates every 1 second
4. ✅ Check terminal for clipboard detection messages

### Email/Drive events not showing?
1. ✅ Run the simulation script
2. ✅ Check JSON log file exists in `logs/` folder
3. ✅ Restart dashboard if needed (File → Exit, then reopen)
4. ✅ Click "START MONITORING"

---

## 🚀 All Tests Pass Criteria

✅ Email: 10 events, 3 ALLOWED, 7 BLOCKED
✅ Drives: Multiple events with data size tracking  
✅ Clipboard: 15 events with pattern detection
✅ Behavioral: 7 events with risk scores
✅ Overview: Critical alerts from all modules
✅ Clear Logs: Empties all JSON files and tables

**All 4 test scripts are working and validated!** 🎉
