"""
File Monitoring Module
Real-time file monitoring, classification, and pattern detection
ML-enhanced PII detection with hybrid approach
"""

from .file_monitor import FileMonitor

# Try to import FileClassifier from both possible locations
try:
    from .file_classifier import FileClassifier
except ImportError:
    try:
        from .classifier import FileClassifier
    except ImportError:
        print("Warning: FileClassifier not available")
        FileClassifier = None

# Import hybrid detector
try:
    from .hybrid_detector import HybridPIIDetector
except ImportError:
    print("Warning: HybridPIIDetector not available")
    HybridPIIDetector = None

# Import ML classifier (optional)
try:
    from .ml_classifier import MLPIIDetector, ML_AVAILABLE
except ImportError:
    print("Warning: MLPIIDetector not available")
    MLPIIDetector = None
    ML_AVAILABLE = False

__all__ = ['FileMonitor', 'FileClassifier', 'HybridPIIDetector', 'MLPIIDetector', 'ML_AVAILABLE']
