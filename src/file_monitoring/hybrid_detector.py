"""
Hybrid PII Detector - Combines ML and Regex Pattern Matching
Provides comprehensive coverage with ML contextual understanding + fast regex patterns
"""

from typing import Dict, List, Set, Optional
from src.pattern_matcher import PatternMatcher

# Import ML classifier with error handling for DLL issues
try:
    from src.file_monitoring.ml_classifier import MLPIIDetector, ML_AVAILABLE
except (ImportError, OSError) as e:
    ML_AVAILABLE = False
    MLPIIDetector = None
    print(f"Warning: ML classifier not available. Using regex-only mode. Error: {type(e).__name__}")

from src.utils.logger import get_logger


class HybridPIIDetector:
    """
    Hybrid detector that combines:
    1. ML-based detection (contextual, high accuracy)
    2. Regex-based detection (fast, comprehensive patterns)
    
    Strategy:
    - Use regex for fast, simple pattern matching (credit cards, SSN, etc.)
    - Use ML for contextual validation and complex PII (names, addresses)
    - Combine results with confidence scoring
    - Reduce false positives by cross-validation
    """
    
    def __init__(self, config=None, custom_keywords=None, enable_ml=True):
        """
        Initialize hybrid detector
        
        Args:
            config: Configuration object
            custom_keywords: List of custom keywords to monitor
            enable_ml: Enable ML-based detection (if available)
        """
        self.logger = get_logger(__name__)
        
        # Initialize regex-based pattern matcher
        self.pattern_matcher = PatternMatcher(
            patterns=config.sensitive_patterns if config and hasattr(config, 'sensitive_patterns') else None,
            use_builtin=True,
            custom_keywords=custom_keywords or []
        )
        
        # Initialize ML-based detector
        self.ml_detector = None
        if enable_ml and ML_AVAILABLE:
            try:
                self.ml_detector = MLPIIDetector()
                if self.ml_detector.is_available():
                    self.logger.info("Hybrid detector: ML + Regex patterns active")
                else:
                    self.logger.info("Hybrid detector: Regex patterns only (ML model not loaded)")
            except Exception as e:
                self.logger.warning(f"Failed to initialize ML detector: {e}")
                self.logger.info("Hybrid detector: Regex patterns only")
        else:
            self.logger.info("Hybrid detector: Regex patterns only (ML disabled or not available)")
    
    def scan_text(self, text: str) -> Dict[str, List[str]]:
        """
        Scan text using hybrid approach (ML + Regex)
        
        Args:
            text: Text to scan
        
        Returns:
            Dictionary of pattern_name -> [matched_values]
        """
        # Always use regex patterns
        regex_results = self.pattern_matcher.scan_text(text)
        
        # If ML is available, enhance with ML detection
        if self.ml_detector and self.ml_detector.is_available():
            ml_results = self.ml_detector.detect_pii_in_text(text)
            
            # Merge ML results into regex results
            merged_results = self._merge_detections(regex_results, ml_results)
            return merged_results
        
        return regex_results
    
    def scan_text_with_confidence(self, text: str) -> Dict[str, Dict]:
        """
        Scan text with confidence levels (HIGH/MEDIUM/LOW)
        
        Args:
            text: Text to scan
        
        Returns:
            Dictionary of pattern_name -> {confidence: str, matches: List[str], ml_enhanced: bool}
        """
        # Get regex-based confidence results
        confidence_results = self.pattern_matcher.scan_text_with_confidence(text)
        
        # If ML is available, enhance confidence levels
        if self.ml_detector and self.ml_detector.is_available():
            ml_results = self.ml_detector.detect_pii_in_text(text)
            
            # Enhance confidence based on ML validation
            enhanced_results = self._enhance_confidence_with_ml(confidence_results, ml_results, text)
            return enhanced_results
        
        return confidence_results
    
    def scan_file(self, file_path: str) -> Dict[str, List[str]]:
        """
        Scan file using hybrid approach
        
        Args:
            file_path: Path to file
        
        Returns:
            Dictionary of pattern_name -> [matched_values]
        """
        # Always use regex patterns
        regex_results = self.pattern_matcher.scan_file(file_path)
        
        # Handle None results from empty files
        if regex_results is None:
            regex_results = {}
        
        # If ML is available, enhance with ML detection
        if self.ml_detector and self.ml_detector.is_available():
            ml_results = self.ml_detector.scan_file(file_path)
            
            # Merge results
            merged_results = self._merge_detections(regex_results, ml_results)
            return merged_results
        
        return regex_results
    
    def _merge_detections(self, regex_results: Dict[str, List[str]],
                          ml_results: Dict[str, List[Dict]]) -> Dict[str, List[str]]:
        """
        Merge regex and ML detection results
        
        Args:
            regex_results: Results from regex pattern matcher (can be None or empty)
            ml_results: Results from ML detector (can be None or empty)
        
        Returns:
            Merged dictionary of detections
        """
        # Handle None or empty regex results
        if not regex_results:
            merged = {}
        else:
            merged = dict(regex_results)  # Start with regex results
        
        # Handle None or empty ML results
        if not ml_results:
            return merged
        
        # Add ML-detected items
        for category, items in ml_results.items():
            # Map ML category to pattern name
            pattern_name = f"{category}_ml"
            
            if pattern_name not in merged:
                merged[pattern_name] = []
            
            # Extract text values from ML results
            for item in items:
                text_value = item.get('text', '')
                if text_value and text_value not in merged[pattern_name]:
                    merged[pattern_name].append(text_value)
        
        return merged
    
    def _enhance_confidence_with_ml(self, confidence_results: Dict[str, Dict],
                                    ml_results: Dict[str, List[Dict]],
                                    text: str) -> Dict[str, Dict]:
        """
        Enhance confidence levels using ML validation
        
        Strategy:
        - If ML confirms a MEDIUM confidence match -> upgrade to HIGH
        - If ML detects additional PII -> add with HIGH confidence
        - ML confidence scores are used to validate regex matches
        
        Args:
            confidence_results: Regex-based confidence results
            ml_results: ML detection results (can be None or empty)
            text: Original text
        
        Returns:
            Enhanced confidence results
        """
        enhanced = dict(confidence_results)
        
        # Handle None or empty ML results
        if not ml_results:
            return enhanced
        
        # Create a map of detected text snippets from ML
        ml_detected_texts = set()
        for category, items in ml_results.items():
            for item in items:
                ml_detected_texts.add(item.get('text', '').lower())
        
        # Enhance existing regex detections
        for pattern_name, data in enhanced.items():
            matches = data.get('matches', [])
            current_confidence = data.get('confidence', 'low')
            
            # Check if any regex match is confirmed by ML
            ml_confirmed = any(match.lower() in ml_detected_texts for match in matches)
            
            if ml_confirmed and current_confidence == 'medium':
                # Upgrade MEDIUM to HIGH if ML confirms
                enhanced[pattern_name]['confidence'] = 'high'
                enhanced[pattern_name]['ml_enhanced'] = True
                self.logger.debug(f"ML upgraded {pattern_name} from MEDIUM to HIGH confidence")
        
        # Add new ML-only detections
        if ml_results:
            for category, items in ml_results.items():
                pattern_name = f"{category}_ml"
            
            if pattern_name not in enhanced:
                ml_matches = [item.get('text', '') for item in items]
                ml_confidence = max([item.get('confidence', 0) for item in items], default=0)
                
                # Determine confidence level based on ML score
                if ml_confidence >= 0.9:
                    confidence = 'high'
                elif ml_confidence >= 0.7:
                    confidence = 'medium'
                else:
                    confidence = 'low'
                
                enhanced[pattern_name] = {
                    'confidence': confidence,
                    'matches': ml_matches,
                    'ml_enhanced': True,
                    'ml_confidence_score': ml_confidence
                }
        
        return enhanced
    
    def get_detection_stats(self) -> Dict[str, any]:
        """
        Get detection statistics
        
        Returns:
            Dictionary with detector stats
        """
        stats = {
            'regex_patterns_count': len(self.pattern_matcher.get_pattern_labels()),
            'ml_enabled': self.ml_detector is not None and self.ml_detector.is_available(),
            'detection_mode': 'hybrid' if (self.ml_detector and self.ml_detector.is_available()) else 'regex_only'
        }
        
        if self.ml_detector:
            stats['ml_loaded'] = self.ml_detector.is_loaded
            stats['ml_available'] = ML_AVAILABLE
        
        return stats
    
    def add_custom_keyword(self, keyword: str):
        """Add custom keyword to regex pattern matcher"""
        self.pattern_matcher.add_custom_keyword(keyword)
    
    def add_custom_pattern(self, label: str, pattern: str):
        """Add custom regex pattern"""
        self.pattern_matcher.add_custom_pattern(label, pattern)
    
    def get_pattern_labels(self) -> List[str]:
        """Get all available pattern labels"""
        labels = self.pattern_matcher.get_pattern_labels()
        
        # Add ML-detected categories if available
        if self.ml_detector and self.ml_detector.is_available():
            ml_labels = [f"{label}_ml" for label in self.ml_detector.pii_labels.values()]
            labels.extend(ml_labels)
        
        return labels
