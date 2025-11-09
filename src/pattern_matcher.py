"""
Pattern matching component for detecting sensitive data
Enhanced with comprehensive PII, API keys, and custom keyword detection
"""

import re
from typing import List, Dict, Optional, Union

try:
    from src.utils.logger import get_logger
except ImportError:
    from src.utils.logger import get_logger

class PatternMatcher:
    
    # Built-in comprehensive patterns for common sensitive data
    BUILTIN_PATTERNS = {
        # Personal Identifiable Information (PII)
        'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
        'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
        'phone_us': r'\b(\+1[-.\s]?)?(\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b',
        'phone_international': r'\+\d{1,3}[-.\s]?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,9}',
        
        # Financial Information - International
        'credit_card': r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
        'credit_card_amex': r'\b3[47]\d{13}\b',
        'credit_card_visa': r'\b4\d{15}\b',
        'credit_card_mastercard': r'\b5[1-5]\d{14}\b',
        'iban': r'\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}([A-Z0-9]?){0,16}\b',
        'routing_number': r'\b\d{9}\b',
        
        # Financial Information - India (HYBRID: Context-aware + Pattern-only)
        # HIGH CONFIDENCE: With context keywords
        'ifsc_high': r'(?i)\b(ifsc|ifsc code|bank code)[\s:=-]*[A-Z]{4}0[A-Z0-9]{6}\b',
        'account_number_high': r'(?i)\b(account|account number|acc no|a\/c)[\s:=-]*\d{9,18}\b',
        'upi_high': r'(?i)\b(upi|upi id|vpa)[\s:=-]*[\w.-]+@[a-z]+\b',
        'gstin_high': r'(?i)\b(gst|gstin|gst number)[\s:=-]*\d{2}[A-Z]{5}\d{4}[A-Z]{1}[A-Z\d]{1}[Z]{1}[A-Z\d]{1}\b',
        
        # MEDIUM CONFIDENCE: Pattern only (could be false positive)
        'ifsc_medium': r'\b[A-Z]{4}0[A-Z0-9]{6}\b',  # IFSC pattern only
        'account_number_medium': r'\b\d{9,18}\b',  # Account number pattern (HIGH false positive!)
        'upi_medium': r'\b[\w.-]+@[a-z]+\b',  # UPI pattern (could match emails)
        'gstin_medium': r'\b\d{2}[A-Z]{5}\d{4}[A-Z]{1}[A-Z\d]{1}[Z]{1}[A-Z\d]{1}\b',  # GST pattern
        
        # Government IDs - USA
        'passport_us': r'\b[A-Z]\d{8}\b',
        'drivers_license': r'\b[A-Z]\d{7,8}\b',
        'tax_id': r'\b\d{2}-\d{7}\b',
        
        # Government IDs - India (HYBRID: Context-aware + Number-only)
        # HIGH CONFIDENCE: With context keywords
        'aadhaar_high': r'(?i)\b(aadhaar|aadhar|uid|uidai)(?:\s+number|\s+no)?[\s:=-]+(\d{4}[-\s]?\d{4}[-\s]?\d{4})\b',
        'pan_high': r'(?i)\b(pan)(?:\s+card|\s+number|\s+no)?[\s:=-]+([A-Z]{5}\d{4}[A-Z])\b',
        'voter_id_high': r'(?i)\b(voter\s+id|epic|electoral)(?:\s+card|\s+number|\s+no)?[\s:=-]+([A-Z]{3}\d{7})\b',
        'passport_india_high': r'(?i)\b(passport)(?:\s+no|\s+number)?[\s:=-]+([A-Z]\d{7})\b',
        
        # MEDIUM CONFIDENCE: Number pattern only (could be false positive)
        'aadhaar_medium': r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}\b',  # 12-digit number
        'pan_medium': r'\b[A-Z]{5}\d{4}[A-Z]\b',  # PAN pattern only
        'voter_id_medium': r'\b[A-Z]{3}\d{7}\b',  # Voter ID pattern
        'driving_license_india': r'\b[A-Z]{2}[-\s]?\d{13}\b',  # DL format
        'passport_india_medium': r'\b[A-Z]\d{7}\b',  # Passport pattern
        
        # API Keys and Tokens
        'api_key_generic': r'\b[A-Za-z0-9_-]{32,}\b',
        'aws_access_key': r'\bAKIA[0-9A-Z]{16}\b',
        'aws_secret_key': r'\b[A-Za-z0-9/+=]{40}\b',
        'github_token': r'\bghp_[A-Za-z0-9]{36}\b',
        'github_oauth': r'\bgho_[A-Za-z0-9]{36}\b',
        'google_api_key': r'\bAIza[0-9A-Za-z_-]{35}\b',
        'slack_token': r'\bxox[baprs]-[0-9]{10,12}-[0-9]{10,12}-[A-Za-z0-9]{24,}\b',
        'stripe_key': r'\b(sk|pk)_(test|live)_[0-9a-zA-Z]{24,}\b',
        'openai_api_key': r'\bsk-[A-Za-z0-9]{48}\b',
        'jwt_token': r'\beyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\b',
        
        # Passwords and Secrets
        'password_pattern': r'(?i)(password|passwd|pwd|secret|token)\s*[:=]\s*["\']?([^\s"\';]+)["\']?',
        'bearer_token': r'\bBearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b',
        'basic_auth': r'\bBasic\s+[A-Za-z0-9+/=]{20,}\b',
        
        # Database Connection Strings
        'connection_string': r'(?i)(mongodb|mysql|postgresql|mssql):\/\/[^\s]+',
        'database_url': r'(?i)(jdbc|odbc):[\w\d:/@.-]+',
        
        # IP Addresses and Network
        'ipv4': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
        'ipv6': r'\b([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b',
        'mac_address': r'\b([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})\b',
        
        # Healthcare
        'medical_record': r'\bMRN[:\s]?\d{6,10}\b',
        'health_insurance': r'\b\d{3}-\d{2}-\d{4}-\d{2}\b',
        
        # URLs with credentials
        'url_with_creds': r'(?i)https?://[^:@]+:[^:@]+@[^\s]+',
        
        # Private Keys
        'private_key': r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----',
        'ssh_key': r'\bssh-rsa\s+[A-Za-z0-9+/]{200,}\b',
    }
    
    def __init__(self, patterns: Optional[List[Union[str, dict]]] = None, 
                 use_builtin: bool = True,
                 custom_keywords: Optional[List[str]] = None):
        """
        Initialize PatternMatcher with patterns
        
        Args:
            patterns: List of custom regex patterns (str or dict with 'label' and 'pattern')
            use_builtin: Whether to use built-in patterns (default: True)
            custom_keywords: List of custom keywords to detect (case-insensitive)
        """
        self.logger = get_logger(__name__)
        self.custom_keywords = custom_keywords or []
        
        # Start with builtin patterns if enabled
        all_patterns = []
        if use_builtin:
            for label, pattern in self.BUILTIN_PATTERNS.items():
                all_patterns.append({'label': label, 'pattern': pattern})
        
        # Add custom patterns
        if patterns:
            all_patterns.extend(patterns)
        
        # Add custom keywords as patterns
        for keyword in self.custom_keywords:
            all_patterns.append({
                'label': f'keyword_{keyword.lower().replace(" ", "_")}',
                'pattern': r'\b' + re.escape(keyword) + r'\b'
            })
        
        self.patterns = self._compile_patterns(all_patterns)
        self.logger.info(f"PatternMatcher initialized with {len(self.patterns)} patterns")
        
    def _compile_patterns(self, patterns: List[Union[str, dict]]) -> List[Dict]:
        """
        Compile regex patterns for efficient matching, supporting dicts with label and pattern
        """
        compiled_patterns = []
        for p in patterns:
            if isinstance(p, dict):
                label = p.get('label', 'other')
                pattern = p.get('pattern', '')
            else:
                label = 'other'
                pattern = p
            try:
                compiled_patterns.append({
                    'label': label,
                    'pattern': pattern,
                    'regex': re.compile(pattern, re.IGNORECASE)
                })
            except re.error as e:
                self.logger.error(f"Invalid regex pattern '{pattern}': {str(e)}")
        return compiled_patterns

    def scan_text(self, text: str) -> Optional[Dict[str, List[str]]]:
        """
        Scan text for sensitive patterns
        Returns a dictionary of pattern types and matched values
        """
        if not text:
            return None

        matches = {}
        for p in self.patterns:
            try:
                found_matches = p['regex'].findall(text)
                if found_matches:
                    # Handle tuples from regex groups (e.g., password patterns)
                    if isinstance(found_matches[0], tuple):
                        # Extract the actual matched value from the tuple
                        found_matches = [match[-1] if isinstance(match, tuple) else match 
                                       for match in found_matches]
                    
                    label = p['label']
                    if label not in matches:
                        matches[label] = []
                    matches[label].extend(found_matches)
            except Exception as e:
                self.logger.error(f"Error matching pattern '{p['pattern']}': {str(e)}")
        
        # Remove duplicates while preserving order
        for key in matches:
            matches[key] = list(dict.fromkeys(matches[key]))
        
        return matches if matches else None
    
    def scan_text_with_confidence(self, text: str) -> Optional[Dict[str, Dict]]:
        """
        Scan text for sensitive patterns with confidence levels
        
        Returns:
            Dictionary with pattern types and confidence scores:
            {
                'pattern_type': {
                    'matches': ['value1', 'value2'],
                    'confidence': 'high' | 'medium' | 'low'
                }
            }
        
        Confidence Levels:
            HIGH: Pattern with context keywords (e.g., "Aadhaar: 1234...")
            MEDIUM: Pattern only, no context (could be false positive)
            LOW: Generic patterns with high false positive rate
        """
        if not text:
            return None
        
        # Define confidence categories
        high_confidence_keywords = ['_high', 'email', 'credit_card_', 'aws_', 'github_', 
                                    'google_api', 'slack_token', 'stripe_key', 'openai_api',
                                    'jwt_token', 'password_pattern', 'private_key', 'ssh_key']
        
        medium_confidence_keywords = ['_medium', 'ssn', 'phone_', 'ifsc_', 'pan_', 
                                      'aadhaar_', 'gstin_', 'upi_']
        
        low_confidence_keywords = ['account_number_medium', 'api_key_generic', 'ipv4']
        
        matches = {}
        for p in self.patterns:
            try:
                found_matches = p['regex'].findall(text)
                if found_matches:
                    # Handle tuples from regex groups
                    if isinstance(found_matches[0], tuple):
                        found_matches = [match[-1] if isinstance(match, tuple) else match 
                                       for match in found_matches]
                    
                    label = p['label']
                    
                    # Determine confidence level
                    if any(keyword in label for keyword in high_confidence_keywords):
                        confidence = 'high'
                    elif any(keyword in label for keyword in medium_confidence_keywords):
                        confidence = 'medium'
                    elif any(keyword in label for keyword in low_confidence_keywords):
                        confidence = 'low'
                    else:
                        confidence = 'medium'  # Default
                    
                    # Remove duplicates
                    unique_matches = list(dict.fromkeys(found_matches))
                    
                    if label not in matches:
                        matches[label] = {
                            'matches': unique_matches,
                            'confidence': confidence
                        }
                    else:
                        # Merge matches if pattern appears multiple times
                        existing = matches[label]['matches']
                        matches[label]['matches'] = list(dict.fromkeys(existing + unique_matches))
                        
            except Exception as e:
                self.logger.error(f"Error matching pattern '{p['pattern']}': {str(e)}")
        
        return matches if matches else None
    
    def get_high_confidence_matches(self, text: str) -> Optional[Dict[str, List[str]]]:
        """
        Get only HIGH confidence matches (recommended for blocking actions)
        Returns standard format: {'pattern_type': ['match1', 'match2']}
        """
        all_matches = self.scan_text_with_confidence(text)
        if not all_matches:
            return None
        
        high_confidence = {}
        for pattern, data in all_matches.items():
            if data['confidence'] == 'high':
                high_confidence[pattern] = data['matches']
        
        return high_confidence if high_confidence else None
    
    def get_medium_confidence_matches(self, text: str) -> Optional[Dict[str, List[str]]]:
        """
        Get only MEDIUM confidence matches (recommended for alerts)
        Returns standard format: {'pattern_type': ['match1', 'match2']}
        """
        all_matches = self.scan_text_with_confidence(text)
        if not all_matches:
            return None
        
        medium_confidence = {}
        for pattern, data in all_matches.items():
            if data['confidence'] == 'medium':
                medium_confidence[pattern] = data['matches']
        
        return medium_confidence if medium_confidence else None
    
    def add_custom_keyword(self, keyword: str):
        """Add a custom keyword to detect"""
        if keyword not in self.custom_keywords:
            self.custom_keywords.append(keyword)
            pattern_dict = {
                'label': f'keyword_{keyword.lower().replace(" ", "_")}',
                'pattern': r'\b' + re.escape(keyword) + r'\b'
            }
            compiled = self._compile_patterns([pattern_dict])
            if compiled:
                self.patterns.extend(compiled)
                self.logger.info(f"Added custom keyword: {keyword}")
    
    def add_custom_pattern(self, label: str, pattern: str):
        """Add a custom regex pattern"""
        pattern_dict = {'label': label, 'pattern': pattern}
        compiled = self._compile_patterns([pattern_dict])
        if compiled:
            self.patterns.extend(compiled)
            self.logger.info(f"Added custom pattern: {label}")
    
    def remove_pattern(self, label: str):
        """Remove a pattern by label"""
        self.patterns = [p for p in self.patterns if p['label'] != label]
        self.logger.info(f"Removed pattern: {label}")
    
    def get_pattern_labels(self) -> List[str]:
        """Get all pattern labels"""
        return [p['label'] for p in self.patterns]
    
    def get_match_summary(self, text: str) -> Dict[str, int]:
        """
        Get a summary of matches (count only, not actual values)
        Useful for privacy-preserving reporting
        """
        matches = self.scan_text(text)
        if not matches:
            return {}
        return {label: len(values) for label, values in matches.items()}

    def scan_file(self, file_path: str) -> Optional[Dict[str, List[str]]]:
        """
        Scan a file for sensitive patterns
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                self.logger.info(f"Scanning file {file_path} for sensitive data.")
                return self.scan_text(content)
        except UnicodeDecodeError:
            # Skip binary files
            self.logger.warning(f"Skipped binary file: {file_path}")
            return None
        except Exception as e:
            self.logger.error(f"Error scanning file {file_path}: {str(e)}")
            return None

    def _get_pattern_type(self, pattern: str) -> str:
        """
        Determine the type of sensitive data from the pattern
        """
        pattern = pattern.lower()
        
        if 'email' in pattern:
            return 'email'
        elif 'credit' in pattern or 'card' in pattern:
            return 'credit_card'
        elif 'api' in pattern and 'key' in pattern:
            return 'api_key'
        elif 'ssn' in pattern or 'social' in pattern:
            return 'ssn'
        elif 'password' in pattern:
            return 'password'
        else:
            return 'other' 
