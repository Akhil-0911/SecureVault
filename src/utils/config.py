
import os
import json
from pathlib import Path
from dotenv import load_dotenv

class Config:
    def __init__(self, config_file):
        self.config_file = config_file
        self.load_config()
        self.sensitive_patterns = []
        self.monitored_directories = []
        self.email_settings = {}
        self.notification_settings = {}
        self.security_policies = {}
        self.security_settings = {}
        self.database_settings = {}

    def load_config(self):
        with open(self.config_file, 'r') as f:
            self.config = json.load(f)

def load_config() -> Config:
    # Load environment variables
    load_dotenv()
    
    config = Config('config.json')
    
    # Try to load from config.json if it exists
    config_path = Path('config.json')
    if config_path.exists():
        with open(config_path, 'r') as f:
            config_json = json.load(f)
        config.sensitive_patterns = config_json.get('sensitive_patterns', config.sensitive_patterns)
        config.monitored_directories = config_json.get('monitoring_settings', {}).get('monitored_directories', config.monitored_directories)
        config.email_settings = config_json.get('email_settings', config.email_settings)
        config.notification_settings = config_json.get('notification_settings', config.notification_settings)
        config.security_policies = config_json.get('security_policies', config.security_policies)
        config.security_settings = config_json.get('security_settings', config.security_settings)
        config.database_settings = config_json.get('database_settings', config.database_settings)
    else:
        # Load sensitive patterns
        config.sensitive_patterns = [
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',  # Email
            r'\b\d{16}\b',  # Credit card
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',  # API keys
            r'\b\d{3}-\d{2}-\d{4}\b',  # SSN
        ]
        
        # Load monitored directories
        config.monitored_directories = [
            str(Path.home() / "Documents"),
            str(Path.home() / "Downloads"),
            str(Path.home() / "Desktop"),
        ]
        
        # Load email settings
        config.email_settings = {
            "smtp_server": os.getenv("SMTP_SERVER", "smtp.gmail.com"),
            "smtp_port": int(os.getenv("SMTP_PORT", "587")),
            "smtp_username": os.getenv("SMTP_USERNAME", ""),
            "smtp_password": os.getenv("SMTP_PASSWORD", ""),
        }
        
        # Load notification settings
        config.notification_settings = {
            "telegram_bot_token": os.getenv("TELEGRAM_BOT_TOKEN", ""),
            "telegram_chat_id": os.getenv("TELEGRAM_CHAT_ID", ""),
            "slack_webhook_url": os.getenv("SLACK_WEBHOOK_URL", ""),
        }
        
        # Load security policies
        config.security_policies = {
            "block_external_drives": True,
            "monitor_clipboard": True,
            "scan_email_attachments": True,
            "alert_on_sensitive_data": True,
            "quarantine_suspicious_files": True,
        }
        
        # Load security settings (default)
        config.security_settings = {
            "encryption_key": "securevault_default_key_change_this",
            "quarantine_directory": "./quarantine"
        }
        
        # Load database settings
        config.database_settings = {
            "database_url": os.getenv("DATABASE_URL", "sqlite:///securevault.db"),
        }
    return config

def save_config(config: Config, config_file: str = "config.json"):
    config_dict = {
        "sensitive_patterns": config.sensitive_patterns,
        "monitored_directories": config.monitored_directories,
        "email_settings": config.email_settings,
        "notification_settings": config.notification_settings,
        "security_policies": config.security_policies,
        "security_settings": config.security_settings,
        "database_settings": config.database_settings,
    }
    
    with open(config_file, 'w') as f:
        json.dump(config_dict, f, indent=4) 