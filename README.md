# SecureVault DLP System

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://python.org)
[![PyQt5](https://img.shields.io/badge/PyQt5-5.15%2B-green.svg)](https://pypi.org/project/PyQt5/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## 🛡️ Overview

**SecureVault** is a comprehensive Data Loss Prevention (DLP) system designed to monitor, analyze, and protect sensitive data across multiple channels in real-time. The system provides enterprise-grade security monitoring with an intuitive modern dashboard interface.

## 🚀 Key Features

### 📊 Real-Time Monitoring Dashboard
- **Modern PyQt5 Interface** - Professional, responsive UI with real-time updates
- **Multi-Tab Monitoring** - Dedicated views for different security domains
- **Dynamic Visualization** - Color-coded alerts, progress indicators, and statistics
- **Export Capabilities** - PDF and CSV report generation

### 🔒 Comprehensive Security Monitoring

#### 📁 File System Monitoring
- Real-time file system change detection
- Sensitive data pattern recognition (SSN, Credit Cards, PII)
- Automated file classification and risk scoring
- Quarantine system for high-risk files

#### 📧 Email Security
- Outgoing email content analysis
- Attachment scanning for sensitive data
- SMTP integration with blocking capabilities
- Policy-based email filtering

#### 💾 External Drive & USB Control
- Automatic USB/external drive detection
- Write protection policies
- File transfer monitoring and blocking
- Whitelist/blacklist management
- Role-based access control

#### 📋 Clipboard Monitoring
- Real-time clipboard content analysis
- Sensitive data detection in copied content
- Pattern-based blocking (SSN, Credit Cards, API Keys)
- User activity tracking

#### 🧠 Behavioral Analysis
- User behavior pattern detection
- Anomaly identification (rapid file access, unusual timing)
- Risk scoring algorithms
- Insider threat detection

#### 🔐 Policy Engine
- Role-based access control (IT, HR, Finance, Sales, Marketing, Guest)
- Department-specific security policies
- Configurable file size limits and type restrictions
- Approval workflow integration

## 📋 System Requirements

- **Operating System**: Windows 10/11, macOS 10.14+, Linux (Ubuntu 18.04+)
- **Python**: 3.8 or higher
- **Memory**: 4GB RAM minimum (8GB recommended)
- **Storage**: 1GB free space
- **Network**: Internet connection for email monitoring

## 🔧 Installation

### 1. Clone Repository
```bash
git clone https://github.com/yourusername/securevault-dlp.git
cd securevault-dlp
```

### 2. Create Virtual Environment
```bash
python -m venv .venv
```

### 3. Activate Virtual Environment
**Windows:**
```bash
.venv\Scripts\activate
```

**macOS/Linux:**
```bash
source .venv/bin/activate
```

### 4. Install Dependencies
```bash
pip install -r requirements.txt
```

## ⚙️ Configuration

### 1. Basic Configuration
Copy the sample configuration and customize:
```bash
cp config.sample.json config.json
```

### 2. Email Settings (Optional)
Edit `config.json` to add your SMTP settings:
```json
{
  "email_settings": {
    "smtp_server": "smtp.gmail.com",
    "smtp_port": 587,
    "smtp_username": "your-email@gmail.com",
    "smtp_password": "your-app-password"
  }
}
```

### 3. Monitored Directories
Configure directories to monitor:
```json
{
  "monitored_directories": [
    "C:\\Users\\YourName\\Documents",
    "C:\\Users\\YourName\\Desktop"
  ]
}
```

## 🚀 Quick Start

### 1. Launch Dashboard
```bash
python src/main.py
```

### 2. Start Monitoring
1. Click **"▶ START MONITORING"** in the dashboard
2. The system will begin real-time monitoring
3. Watch the tabs populate with security events

### 3. Run Test Simulations
Test the system with pre-built simulation scripts:

```bash
# Test email monitoring
python simulate_email_simple.py

# Test clipboard monitoring
python simulate_clipboard_simple.py

# Test USB/drive monitoring
python simulate_usb_simple.py

# Test behavioral analysis
python simulate_behavioral_simple.py
```

## 📱 Dashboard Features

### Main Interface Tabs

1. **📊 Dashboard Overview** - System status and critical alerts
2. **📁 Data Classification** - File monitoring and classification results
3. **📋 File Monitoring** - Real-time file system events
4. **📋 Clipboard Monitoring** - Clipboard security events
5. **🧠 Behavioral Analysis** - User behavior anomalies
6. **🔐 Security Policies** - Policy management and violations
7. **💾 External Drives & USB** - USB device and transfer monitoring
8. **📧 Email Monitoring** - Email security events and blocking

### Control Panel Features

- **▶ START/STOP** - Monitor control
- **⟲ CLEAR LOGS** - Reset all monitoring data
- **📄 EXPORT PDF** - Generate comprehensive PDF reports
- **📊 EXPORT CSV** - Export data for analysis

## 🔍 Monitoring Capabilities

### Sensitive Data Patterns Detected

| Pattern Type | Examples | Risk Level |
|-------------|----------|------------|
| **SSN** | 123-45-6789, 123456789 | HIGH |
| **Credit Cards** | 4532-1234-5678-9010 | HIGH |
| **Phone Numbers** | (555) 123-4567 | MEDIUM |
| **Email Addresses** | user@domain.com | MEDIUM |
| **IP Addresses** | 192.168.1.1 | MEDIUM |
| **API Keys** | sk_test_123abc... | CRITICAL |
| **Passwords** | password=secret | HIGH |

### File Types Monitored

- **Documents**: PDF, DOC, DOCX, XLS, XLSX, PPT, PPTX
- **Text Files**: TXT, CSV, JSON, XML
- **Images**: JPG, PNG, GIF, BMP
- **Archives**: ZIP, RAR, 7Z
- **Code**: PY, JS, HTML, CSS
- **Executables**: EXE, MSI, BAT

## 📊 Reports and Analytics

### PDF Reports Include:
- Executive summary with key metrics
- Detailed event logs by category
- Security policy compliance status
- Behavioral analysis findings
- Risk assessment and recommendations

### CSV Exports Contain:
- All monitoring events with timestamps
- Categorized data for analysis
- Policy violation details
- User activity patterns

## 🔐 Security Policies

### Department-Based Access Control

| Department | USB Access | Email | File Size Limit | Special Restrictions |
|-----------|------------|-------|------------------|---------------------|
| **IT** | ✅ Full | ✅ Yes | Unlimited | Admin privileges |
| **HR** | ❌ No | ✅ Yes | 50MB | Sensitive HR data protection |
| **Finance** | ❌ No | ✅ Yes | 25MB | Financial data restrictions |
| **Sales** | ✅ Limited | ✅ Yes | 100MB | Presentation files only |
| **Marketing** | ✅ Yes | ✅ Yes | 200MB | Creative content allowed |
| **Guest** | ❌ No | ❌ No | Read-only | Minimal access |

## 🧪 Testing and Validation

### Comprehensive Test Suite
Run all tests to validate system functionality:
```bash
python tests/run_all_comprehensive_tests.py
```

### Individual Component Tests
```bash
# Test file monitoring
python tests/test_file_monitoring.py

# Test email system
python tests/test_email_monitoring.py

# Test behavioral analysis
python tests/test_behavioral_analysis.py

# Test policy engine
python tests/test_policy_engine.py
```

## 📁 Project Structure

```
securevault-dlp/
├── src/                          # Main source code
│   ├── main.py                   # Application entry point
│   ├── behavioral_analysis/      # Behavioral monitoring
│   ├── clipboard_screen_monitoring/ # Clipboard security
│   ├── dashboard_reporting/      # UI and reporting
│   ├── drive_monitoring/         # USB/external drive control
│   ├── email_upload_monitoring/  # Email security
│   ├── file_monitoring/          # File system monitoring
│   ├── security_policy/          # Policy engine
│   └── utils/                    # Utilities and helpers
├── tests/                        # Test suite
├── logs/                         # System logs
├── reports/                      # Generated reports
├── quarantine/                   # Quarantined files
├── config.json                   # Configuration
├── requirements.txt              # Python dependencies
└── README.md                     # This file
```

## 🔧 Advanced Configuration

### Custom Pattern Detection
Add custom sensitive data patterns in `config.json`:
```json
{
  "custom_patterns": {
    "employee_id": {
      "pattern": "EMP-\\d{6}",
      "description": "Employee ID numbers",
      "risk_level": "MEDIUM"
    }
  }
}
```

### Webhook Integration
Configure webhooks for real-time alerts:
```json
{
  "webhooks": {
    "security_alerts": "https://your-server.com/alerts",
    "policy_violations": "https://your-server.com/violations"
  }
}
```

## 📝 Logging and Monitoring

### Log Files
- `logs/file_monitoring.log` - File system events
- `logs/email_monitoring.json` - Email security events
- `logs/behavioral_analysis.json` - Behavioral anomalies
- `logs/drive_monitoring.json` - USB/drive activities
- `logs/system.log` - System-wide events

### Real-Time Monitoring
The dashboard updates every second with new events, providing:
- Live event streams
- Instant security alerts
- Real-time statistics
- System health indicators

## 🚨 Alert System

### Alert Levels
- **🔴 CRITICAL** - Immediate attention required (data exfiltration, malware)
- **🟡 HIGH** - Potential security issue (policy violations, suspicious activity)
- **🔵 MEDIUM** - Notable events (large file transfers, unusual access)
- **⚪ LOW** - Informational (normal operations, system status)

## 🛠️ Troubleshooting

### Common Issues

**Dashboard won't start:**
```bash
# Check Python version
python --version

# Reinstall dependencies
pip install -r requirements.txt --force-reinstall
```

**Monitoring not detecting files:**
- Check monitored directories in `config.json`
- Ensure proper file permissions
- Verify antivirus software isn't blocking

**Email monitoring fails:**
- Verify SMTP credentials in `config.json`
- Check network connectivity
- Ensure "App Passwords" enabled for Gmail

### Debug Mode
Run in debug mode for detailed logging:
```bash
python src/main.py --debug
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📜 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **PyQt5** for the excellent GUI framework
- **Watchdog** for file system monitoring
- **ReportLab** for PDF generation
- **Cryptography** for secure data handling

## 📞 Support

For support, questions, or feature requests:
- 📧 Email: support@securevault-dlp.com
- 🐛 Issues: [GitHub Issues](https://github.com/yourusername/securevault-dlp/issues)
- 📚 Documentation: [Wiki](https://github.com/yourusername/securevault-dlp/wiki)

---

**⚡ Built with ❤️ for enterprise security and data protection**