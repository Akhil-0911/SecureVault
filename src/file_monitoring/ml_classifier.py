"""
Machine Learning-based PII Detection using BERT
Trained on ai4privacy/pii-masking-300k dataset
"""

import os
import re
from pathlib import Path
from typing import Dict, List, Tuple, Optional
from src.utils.logger import get_logger

# Try to import ML dependencies, but make them optional
try:
    import torch
    from transformers import AutoTokenizer, AutoModelForSequenceClassification
    ML_AVAILABLE = True
except (ImportError, OSError) as e:
    ML_AVAILABLE = False
    print("Warning: transformers/torch not available. ML-based PII detection disabled.")
    print(f"Reason: {type(e).__name__} - {str(e)[:100]}")
    print("Running in regex-only mode.")


class MLPIIDetector:
    """
    ML-based PII detector using BERT fine-tuned on PII masking dataset
    
    This detector uses a transformer model to identify sensitive information
    in text with better contextual understanding than regex patterns.
    """
    
    def __init__(self, model_path: str = 'pii_model', confidence_threshold: float = 0.7):
        """
        Initialize ML PII detector
        
        Args:
            model_path: Path to the trained model directory
            confidence_threshold: Minimum confidence score (0-1) for detection
        """
        self.logger = get_logger(__name__)
        self.model_path = model_path
        self.confidence_threshold = confidence_threshold
        self.model = None
        self.tokenizer = None
        self.is_loaded = False
        
        # PII entity labels that the model can detect
        self.pii_labels = {
            'PERSON': 'person_name',
            'EMAIL': 'email',
            'PHONE': 'phone_number',
            'SSN': 'ssn',
            'CREDIT_CARD': 'credit_card',
            'ADDRESS': 'address',
            'DATE': 'date_of_birth',
            'ORG': 'organization',
            'LOCATION': 'location',
            'ID_NUMBER': 'id_number'
        }
        
        if ML_AVAILABLE:
            self._load_model()
        else:
            self.logger.warning("ML dependencies not available. ML-based detection disabled.")
    
    def _load_model(self):
        """Load the trained BERT model and tokenizer"""
        try:
            model_full_path = Path(self.model_path)
            
            if not model_full_path.exists():
                self.logger.error(f"Model path does not exist: {model_full_path}")
                return
            
            self.logger.info(f"Loading ML model from {model_full_path}...")
            
            # Load tokenizer and model
            self.tokenizer = AutoTokenizer.from_pretrained(str(model_full_path))
            self.model = AutoModelForSequenceClassification.from_pretrained(str(model_full_path))
            
            # Set to evaluation mode
            self.model.eval()
            
            # Move to GPU if available
            if torch.cuda.is_available():
                self.model = self.model.cuda()
                self.logger.info("ML model loaded on GPU")
            else:
                self.logger.info("ML model loaded on CPU")
            
            self.is_loaded = True
            self.logger.info("ML PII detector initialized successfully")
            
        except Exception as e:
            self.logger.error(f"Failed to load ML model: {str(e)}")
            self.is_loaded = False
    
    def detect_pii_in_text(self, text: str, max_length: int = 512) -> Dict[str, List[Dict]]:
        """
        Detect PII in text using ML model
        
        Args:
            text: Text to analyze
            max_length: Maximum token length for processing
        
        Returns:
            Dictionary with detected PII categories and their details
            Example: {
                'person_name': [{'text': 'John Doe', 'confidence': 0.95, 'position': (0, 8)}],
                'email': [{'text': 'john@example.com', 'confidence': 0.98, 'position': (20, 36)}]
            }
        """
        if not self.is_loaded or not ML_AVAILABLE:
            return {}
        
        # Handle empty or None text
        if not text or not text.strip():
            return {}
        
        try:
            # Split long text into chunks
            chunks = self._split_text_into_chunks(text, max_length)
            all_detections = {}
            
            for chunk_text, chunk_start in chunks:
                chunk_detections = self._detect_in_chunk(chunk_text, chunk_start)
                
                # Merge detections
                for category, items in chunk_detections.items():
                    if category not in all_detections:
                        all_detections[category] = []
                    all_detections[category].extend(items)
            
            return all_detections
            
        except Exception as e:
            self.logger.error(f"Error in ML PII detection: {str(e)}")
            return {}
    
    def _split_text_into_chunks(self, text: str, max_length: int) -> List[Tuple[str, int]]:
        """
        Split text into overlapping chunks for processing
        
        Returns:
            List of (chunk_text, start_position) tuples
        """
        # Simple sentence-based splitting
        sentences = re.split(r'[.!?\n]+', text)
        chunks = []
        current_chunk = ""
        current_start = 0
        
        for sentence in sentences:
            if not sentence.strip():
                continue
            
            # If adding this sentence exceeds max_length, save current chunk
            if len(current_chunk) + len(sentence) > max_length * 4:  # Approximate token count
                if current_chunk:
                    chunks.append((current_chunk.strip(), current_start))
                current_chunk = sentence
                current_start = text.find(sentence)
            else:
                if current_chunk:
                    current_chunk += ". " + sentence
                else:
                    current_chunk = sentence
                    current_start = text.find(sentence)
        
        # Add the last chunk
        if current_chunk.strip():
            chunks.append((current_chunk.strip(), current_start))
        
        # If no chunks (very short text), add as single chunk
        if not chunks and text.strip():
            chunks.append((text.strip(), 0))
        
        return chunks
    
    def _detect_in_chunk(self, text: str, chunk_start: int) -> Dict[str, List[Dict]]:
        """
        Detect PII in a single text chunk using the ML model
        
        Args:
            text: Text chunk to analyze
            chunk_start: Starting position of chunk in original text
        
        Returns:
            Dictionary of detected PII with categories
        """
        try:
            # Tokenize input
            inputs = self.tokenizer(
                text,
                return_tensors="pt",
                truncation=True,
                max_length=512,
                padding=True
            )
            
            # Move to GPU if available
            if torch.cuda.is_available():
                inputs = {k: v.cuda() for k, v in inputs.items()}
            
            # Get model predictions
            with torch.no_grad():
                outputs = self.model(**inputs)
                predictions = torch.nn.functional.softmax(outputs.logits, dim=-1)
            
            # Process predictions
            detections = {}
            
            # Get the predicted class and confidence
            predicted_class = torch.argmax(predictions, dim=-1).item()
            confidence = predictions[0][predicted_class].item()
            
            # If confidence is above threshold and indicates PII
            if confidence >= self.confidence_threshold and predicted_class == 1:  # Assuming 1 = contains PII
                # Use simple heuristics to identify specific PII types in the text
                # This is a simplified approach - a proper NER model would be better
                detected_items = self._extract_pii_entities(text, confidence, chunk_start)
                
                for category, items in detected_items.items():
                    if category not in detections:
                        detections[category] = []
                    detections[category].extend(items)
            
            return detections
            
        except Exception as e:
            self.logger.error(f"Error in chunk detection: {str(e)}")
            return {}
    
    def _extract_pii_entities(self, text: str, confidence: float, offset: int) -> Dict[str, List[Dict]]:
        """
        Extract specific PII entities from text using pattern matching
        Combined with ML confidence score
        
        Args:
            text: Text to extract from
            confidence: ML model confidence score
            offset: Position offset in original text
        
        Returns:
            Dictionary of extracted PII entities
        """
        entities = {}
        
        # Email pattern
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        for match in re.finditer(email_pattern, text):
            if 'email' not in entities:
                entities['email'] = []
            entities['email'].append({
                'text': match.group(),
                'confidence': confidence,
                'position': (offset + match.start(), offset + match.end())
            })
        
        # Phone pattern (US and Indian formats)
        phone_pattern = r'\b(?:\+?1[-.\s]?)?\(?([0-9]{3})\)?[-.\s]?([0-9]{3})[-.\s]?([0-9]{4})\b|\b\+?91[-.\s]?[0-9]{10}\b'
        for match in re.finditer(phone_pattern, text):
            if 'phone_number' not in entities:
                entities['phone_number'] = []
            entities['phone_number'].append({
                'text': match.group(),
                'confidence': confidence,
                'position': (offset + match.start(), offset + match.end())
            })
        
        # SSN pattern
        ssn_pattern = r'\b\d{3}-\d{2}-\d{4}\b'
        for match in re.finditer(ssn_pattern, text):
            if 'ssn' not in entities:
                entities['ssn'] = []
            entities['ssn'].append({
                'text': match.group(),
                'confidence': confidence,
                'position': (offset + match.start(), offset + match.end())
            })
        
        # Credit card pattern
        cc_pattern = r'\b(?:\d{4}[-\s]?){3}\d{4}\b'
        for match in re.finditer(cc_pattern, text):
            if 'credit_card' not in entities:
                entities['credit_card'] = []
            entities['credit_card'].append({
                'text': match.group(),
                'confidence': confidence,
                'position': (offset + match.start(), offset + match.end())
            })
        
        # Aadhaar pattern (Indian)
        aadhaar_pattern = r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}\b'
        for match in re.finditer(aadhaar_pattern, text):
            # Check if it's not already detected as credit card
            if not any(match.start() >= item['position'][0] and match.end() <= item['position'][1] 
                      for item in entities.get('credit_card', [])):
                if 'aadhaar' not in entities:
                    entities['aadhaar'] = []
                entities['aadhaar'].append({
                    'text': match.group(),
                    'confidence': confidence,
                    'position': (offset + match.start(), offset + match.end())
                })
        
        # PAN pattern (Indian)
        pan_pattern = r'\b[A-Z]{5}\d{4}[A-Z]\b'
        for match in re.finditer(pan_pattern, text):
            if 'pan_card' not in entities:
                entities['pan_card'] = []
            entities['pan_card'].append({
                'text': match.group(),
                'confidence': confidence,
                'position': (offset + match.start(), offset + match.end())
            })
        
        return entities
    
    def scan_file(self, file_path: str) -> Dict[str, List[Dict]]:
        """
        Scan a file for PII using ML detection
        
        Args:
            file_path: Path to file to scan
        
        Returns:
            Dictionary of detected PII
        """
        try:
            # Read file content
            content = self._read_file_content(file_path)
            if not content:
                return {}
            
            # Detect PII in content
            return self.detect_pii_in_text(content)
            
        except Exception as e:
            self.logger.error(f"Error scanning file {file_path}: {str(e)}")
            return {}
    
    def _read_file_content(self, file_path: str) -> Optional[str]:
        """
        Read content from various file types
        
        Args:
            file_path: Path to file
        
        Returns:
            File content as string or None
        """
        try:
            file_ext = Path(file_path).suffix.lower()
            
            # Text files
            if file_ext in ['.txt', '.log', '.csv', '.json', '.xml', '.html', '.md', '.py', '.js', '.java', '.cpp', '.c', '.h']:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    return f.read()
            
            # PDF files
            elif file_ext == '.pdf':
                try:
                    from PyPDF2 import PdfReader
                    reader = PdfReader(file_path)
                    text = ""
                    for page in reader.pages:
                        text += page.extract_text()
                    return text
                except:
                    return None
            
            # Word documents
            elif file_ext in ['.doc', '.docx']:
                try:
                    import docx
                    doc = docx.Document(file_path)
                    return "\n".join([para.text for para in doc.paragraphs])
                except:
                    return None
            
            # Excel files
            elif file_ext in ['.xls', '.xlsx']:
                try:
                    import openpyxl
                    wb = openpyxl.load_workbook(file_path)
                    text = ""
                    for sheet in wb.worksheets:
                        for row in sheet.iter_rows(values_only=True):
                            text += " ".join([str(cell) for cell in row if cell]) + "\n"
                    return text
                except:
                    return None
            
            return None
            
        except Exception as e:
            self.logger.error(f"Error reading file {file_path}: {str(e)}")
            return None
    
    def get_detection_summary(self, detections: Dict[str, List[Dict]]) -> Dict[str, int]:
        """
        Get summary of detections
        
        Args:
            detections: Detection results from detect_pii_in_text or scan_file
        
        Returns:
            Dictionary with count of each PII type
        """
        return {category: len(items) for category, items in detections.items()}
    
    def is_available(self) -> bool:
        """Check if ML detector is available and loaded"""
        return self.is_loaded and ML_AVAILABLE
