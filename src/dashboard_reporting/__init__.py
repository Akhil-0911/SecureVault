"""
Dashboard & Reporting Module
Show incidents, risk scores, timeline of activities, and export reports
"""

from .modern_dashboard import ModernDashboard
from .pattern_settings_dialog import PatternSettingsDialog

# Try to import old Dashboard (uses PySide6)
try:
    from .dashboard import Dashboard
except ImportError:
    print("Warning: Old Dashboard (PySide6) not available, using ModernDashboard only")
    Dashboard = None

# Import ReportGenerator class instead of generate_report function
try:
    from .reporting import ReportGenerator
except ImportError as e:
    print(f"Warning: Could not import ReportGenerator: {e}")
    ReportGenerator = None

__all__ = ['ModernDashboard', 'Dashboard', 'PatternSettingsDialog', 'ReportGenerator']
