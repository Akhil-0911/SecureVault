"""
ML/NLP-based file classification component for SecureVault
"""

import os
import numpy as np
from typing import Dict, List, Optional
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split

# Make NLP libraries optional
try:
    import spacy
    SPACY_AVAILABLE = True
except (ImportError, OSError):
    SPACY_AVAILABLE = False
    print("Warning: spacy not available. Using fallback text processing.")

try:
    import nltk
    from nltk.tokenize import word_tokenize
    from nltk.corpus import stopwords
    NLTK_AVAILABLE = True
except (ImportError, OSError):
    NLTK_AVAILABLE = False
    print("Warning: nltk not available. Using fallback text processing.")

from src.utils.logger import get_logger

class FileClassifier:
    def __init__(self, config):
        self.config = config
        self.logger = get_logger(__name__)
        
        # Initialize NLP components with fallback
        if SPACY_AVAILABLE:
            try:
                self.nlp = spacy.load('en_core_web_sm')
            except OSError:
                self.logger.warning("spacy model not found. Using fallback.")
                self.nlp = None
        else:
            self.nlp = None
            
        if NLTK_AVAILABLE:
            try:
                nltk.download('punkt', quiet=True)
                nltk.download('stopwords', quiet=True)
                self.stop_words = set(stopwords.words('english'))
            except:
                self.stop_words = set()
        else:
            self.stop_words = set()
        
        # Initialize ML pipeline
        self.pipeline = Pipeline([
            ('tfidf', TfidfVectorizer(
                max_features=5000,
                stop_words='english',
                ngram_range=(1, 2)
            )),
            ('classifier', MultinomialNB())
        ])
        
        # File categories
        self.categories = {
            'document': ['doc', 'docx', 'pdf', 'txt', 'rtf'],
            'spreadsheet': ['xls', 'xlsx', 'csv'],
            'presentation': ['ppt', 'pptx'],
            'image': ['jpg', 'jpeg', 'png', 'gif', 'bmp'],
            'code': ['py', 'java', 'cpp', 'js', 'html', 'css'],
            'database': ['db', 'sqlite', 'mdb'],
            'archive': ['zip', 'rar', '7z', 'tar', 'gz']
        }
        
        # Sensitivity levels
        self.sensitivity_levels = {
            'high': ['confidential', 'secret', 'private', 'restricted'],
            'medium': ['internal', 'draft', 'review'],
            'low': ['public', 'shared', 'template']
        }
        
        self.model_trained = False

    def train_model(self, training_data: List[Dict]):
        """
        Train the classification model
        training_data: List of dicts with 'content' and 'category' keys
        """
        try:
            # Prepare training data
            X = [item['content'] for item in training_data]
            y = [item['category'] for item in training_data]
            
            # Split data
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42
            )
            
            # Train model
            self.pipeline.fit(X_train, y_train)
            
            # Evaluate model
            accuracy = self.pipeline.score(X_test, y_test)
            self.logger.info(f"Model trained with accuracy: {accuracy:.2f}")
            
            self.model_trained = True
            
        except Exception as e:
            self.logger.error(f"Error training model: {str(e)}")
            raise

    def classify_file(self, file_path: str) -> Dict:
        """
        Classify a file based on content and metadata
        Returns classification results
        """
        try:
            # Get file extension
            _, ext = os.path.splitext(file_path)
            ext = ext.lower().lstrip('.')
            
            # Initial classification based on extension
            category = self._get_category_from_extension(ext)
            
            # Read file content
            content = self._read_file_content(file_path)
            
            # Extract features
            features = self._extract_features(content)
            
            # Get ML-based classification if model is trained
            ml_category = None
            if self.model_trained:
                ml_category = self.pipeline.predict([content])[0]
            
            # Determine sensitivity level
            sensitivity = self._determine_sensitivity(content, features)
            
            # Get confidence scores
            confidence = self._calculate_confidence(
                category, ml_category, features, sensitivity
            )
            
            return {
                'file_path': file_path,
                'category': category,
                'ml_category': ml_category,
                'sensitivity': sensitivity,
                'confidence': confidence,
                'features': features
            }
            
        except Exception as e:
            self.logger.error(f"Error classifying file {file_path}: {str(e)}")
            return {
                'file_path': file_path,
                'category': 'unknown',
                'sensitivity': 'low',
                'confidence': 0.0,
                'features': {}
            }

    def _get_category_from_extension(self, ext: str) -> str:
        """Get file category based on extension"""
        for category, extensions in self.categories.items():
            if ext in extensions:
                return category
        return 'unknown'

    def _read_file_content(self, file_path: str) -> str:
        """Read file content based on file type"""
        try:
            ext = os.path.splitext(file_path)[1].lower()
            
            if ext in ['.txt', '.csv', '.md', '.json', '.xml', '.html', '.htm']:
                with open(file_path, 'r', encoding='utf-8') as f:
                    return f.read()
            elif ext in ['.doc', '.docx', '.pdf', '.rtf']:
                # TODO: Implement document parsing
                return ""
            elif ext in ['.xls', '.xlsx']:
                # TODO: Implement spreadsheet parsing
                return ""
            else:
                return ""
                
        except Exception as e:
            self.logger.error(f"Error reading file {file_path}: {str(e)}")
            return ""

    def _extract_features(self, content: str) -> Dict:
        """Extract features from file content"""
        try:
            # Process with spaCy
            doc = self.nlp(content)
            
            # Extract named entities
            entities = [ent.text for ent in doc.ents]
            
            # Extract key phrases
            key_phrases = []
            for chunk in doc.noun_chunks:
                if len(chunk.text.split()) > 1:
                    key_phrases.append(chunk.text)
            
            # Extract keywords
            tokens = word_tokenize(content.lower())
            keywords = [word for word in tokens if word not in self.stop_words]
            
            return {
                'entities': entities,
                'key_phrases': key_phrases,
                'keywords': keywords,
                'word_count': len(tokens),
                'sentence_count': len(list(doc.sents))
            }
            
        except Exception as e:
            self.logger.error(f"Error extracting features: {str(e)}")
            return {}

    def _determine_sensitivity(self, content: str, features: Dict) -> str:
        """Determine file sensitivity level"""
        try:
            # Check for sensitivity keywords
            content_lower = content.lower()
            
            for level, keywords in self.sensitivity_levels.items():
                for keyword in keywords:
                    if keyword in content_lower:
                        return level
            
            # Check for sensitive entities
            sensitive_entities = [
                'PERSON', 'ORG', 'GPE', 'MONEY', 'DATE', 'TIME'
            ]
            
            if any(entity in features.get('entities', []) for entity in sensitive_entities):
                return 'high'
            
            return 'low'
            
        except Exception as e:
            self.logger.error(f"Error determining sensitivity: {str(e)}")
            return 'low'

    def _calculate_confidence(
        self,
        category: str,
        ml_category: Optional[str],
        features: Dict,
        sensitivity: str
    ) -> float:
        """Calculate classification confidence score"""
        try:
            confidence = 0.0
            factors = 0
            
            # Category confidence
            if category != 'unknown':
                confidence += 0.4
                factors += 1
            
            # ML classification confidence
            if ml_category and ml_category == category:
                confidence += 0.3
                factors += 1
            
            # Feature-based confidence
            if features.get('word_count', 0) > 100:
                confidence += 0.2
                factors += 1
            
            if features.get('entities'):
                confidence += 0.1
                factors += 1
            
            # Normalize confidence
            return confidence / factors if factors > 0 else 0.0
            
        except Exception as e:
            self.logger.error(f"Error calculating confidence: {str(e)}")
            return 0.0 
