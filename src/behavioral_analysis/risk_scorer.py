
import time
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from src.utils.logger import get_logger

class RiskScorer:
    def __init__(self, config):
        self.config = config
        self.logger = get_logger(__name__)
        self.risk_history = []
        self.risk_weights = {
            'sensitive_file_access': 0.3,
            'external_drive_usage': 0.2,
            'email_violations': 0.15,
            'clipboard_operations': 0.1,
            'screen_captures': 0.1,
            'behavioral_anomalies': 0.15
        }
        self.risk_thresholds = {
            'low': 0.3,
            'medium': 0.6,
            'high': 0.8
        }

    def calculate_risk_score(self, activity_data: Dict) -> Dict:
        try:
            # Calculate individual risk scores
            risk_scores = {
                'sensitive_file_access': self._calculate_file_access_risk(activity_data),
                'external_drive_usage': self._calculate_drive_risk(activity_data),
                'email_violations': self._calculate_email_risk(activity_data),
                'clipboard_operations': self._calculate_clipboard_risk(activity_data),
                'screen_captures': self._calculate_screen_risk(activity_data),
                'behavioral_anomalies': self._calculate_behavioral_risk(activity_data)
            }

            # Calculate weighted average
            overall_score = sum(
                score * self.risk_weights[category]
                for category, score in risk_scores.items()
            )

            # Determine risk level
            risk_level = self._determine_risk_level(overall_score)

            # Generate recommendations
            recommendations = self._generate_recommendations(risk_scores)

            # Create risk assessment
            risk_assessment = {
                'timestamp': datetime.now().isoformat(),
                'overall_score': overall_score,
                'risk_level': risk_level,
                'categories': [
                    {
                        'name': category,
                        'score': score,
                        'weight': self.risk_weights[category]
                    }
                    for category, score in risk_scores.items()
                ],
                'recommendations': recommendations
            }

            # Store in history
            self.risk_history.append(risk_assessment)
            self._prune_history()

            return risk_assessment

        except Exception as e:
            self.logger.error(f"Error calculating risk score: {str(e)}")
            return {
                'timestamp': datetime.now().isoformat(),
                'overall_score': 0.0,
                'risk_level': 'unknown',
                'categories': [],
                'recommendations': ['Error calculating risk score']
            }

    def _calculate_file_access_risk(self, activity_data: Dict) -> float:
        try:
            sensitive_accesses = activity_data.get('sensitive_file_accesses', [])
            if not sensitive_accesses:
                return 0.0

            # Calculate risk based on number and severity of accesses
            total_risk = 0.0
            for access in sensitive_accesses:
                severity = access.get('severity', 'low')
                severity_weight = {
                    'low': 0.3,
                    'medium': 0.6,
                    'high': 1.0
                }.get(severity, 0.3)
                
                total_risk += severity_weight

            return min(total_risk / len(sensitive_accesses), 1.0)

        except Exception as e:
            self.logger.error(f"Error calculating file access risk: {str(e)}")
            return 0.0

    def _calculate_drive_risk(self, activity_data: Dict) -> float:
        try:
            drive_events = activity_data.get('drive_events', [])
            if not drive_events:
                return 0.0

            # Calculate risk based on drive events
            total_risk = 0.0
            for event in drive_events:
                event_type = event.get('type', '')
                if event_type == 'unauthorized_access':
                    total_risk += 1.0
                elif event_type == 'sensitive_data_detected':
                    total_risk += 0.8
                elif event_type == 'write_attempt':
                    total_risk += 0.5

            return min(total_risk / len(drive_events), 1.0)

        except Exception as e:
            self.logger.error(f"Error calculating drive risk: {str(e)}")
            return 0.0

    def _calculate_email_risk(self, activity_data: Dict) -> float:
        try:
            email_violations = activity_data.get('email_violations', [])
            if not email_violations:
                return 0.0

            # Calculate risk based on email violations
            total_risk = 0.0
            for violation in email_violations:
                severity = violation.get('severity', 'low')
                severity_weight = {
                    'low': 0.3,
                    'medium': 0.6,
                    'high': 1.0
                }.get(severity, 0.3)
                
                total_risk += severity_weight

            return min(total_risk / len(email_violations), 1.0)

        except Exception as e:
            self.logger.error(f"Error calculating email risk: {str(e)}")
            return 0.0

    def _calculate_clipboard_risk(self, activity_data: Dict) -> float:
        try:
            clipboard_events = activity_data.get('clipboard_events', [])
            if not clipboard_events:
                return 0.0

            # Calculate risk based on clipboard events
            total_risk = 0.0
            for event in clipboard_events:
                if event.get('contains_sensitive_data', False):
                    total_risk += 1.0
                elif event.get('size', 0) > 1000:  # Large content
                    total_risk += 0.5

            return min(total_risk / len(clipboard_events), 1.0)

        except Exception as e:
            self.logger.error(f"Error calculating clipboard risk: {str(e)}")
            return 0.0

    def _calculate_screen_risk(self, activity_data: Dict) -> float:
        try:
            screen_events = activity_data.get('screen_events', [])
            if not screen_events:
                return 0.0

            # Calculate risk based on screen capture events
            total_risk = 0.0
            for event in screen_events:
                if event.get('contains_sensitive_data', False):
                    total_risk += 1.0
                elif event.get('frequency', 0) > 5:  # High frequency
                    total_risk += 0.5

            return min(total_risk / len(screen_events), 1.0)

        except Exception as e:
            self.logger.error(f"Error calculating screen risk: {str(e)}")
            return 0.0

    def _calculate_behavioral_risk(self, activity_data: Dict) -> float:
        try:
            behavioral_events = activity_data.get('behavioral_events', [])
            if not behavioral_events:
                return 0.0

            # Calculate risk based on behavioral anomalies
            total_risk = 0.0
            for event in behavioral_events:
                severity = event.get('severity', 'low')
                severity_weight = {
                    'low': 0.3,
                    'medium': 0.6,
                    'high': 1.0
                }.get(severity, 0.3)
                
                total_risk += severity_weight

            return min(total_risk / len(behavioral_events), 1.0)

        except Exception as e:
            self.logger.error(f"Error calculating behavioral risk: {str(e)}")
            return 0.0

    def _determine_risk_level(self, score: float) -> str:
        if score >= self.risk_thresholds['high']:
            return 'high'
        elif score >= self.risk_thresholds['medium']:
            return 'medium'
        elif score >= self.risk_thresholds['low']:
            return 'low'
        else:
            return 'minimal'

    def _generate_recommendations(self, risk_scores: Dict) -> List[str]:
        recommendations = []

        # Check each category and generate recommendations
        if risk_scores['sensitive_file_access'] > 0.7:
            recommendations.append(
                "Review and restrict access to sensitive files"
            )
        if risk_scores['external_drive_usage'] > 0.7:
            recommendations.append(
                "Implement stricter external drive policies"
            )
        if risk_scores['email_violations'] > 0.7:
            recommendations.append(
                "Enhance email security policies and monitoring"
            )
        if risk_scores['clipboard_operations'] > 0.7:
            recommendations.append(
                "Implement clipboard restrictions for sensitive data"
            )
        if risk_scores['screen_captures'] > 0.7:
            recommendations.append(
                "Review screen capture policies and implement restrictions"
            )
        if risk_scores['behavioral_anomalies'] > 0.7:
            recommendations.append(
                "Investigate and address behavioral anomalies"
            )

        return recommendations

    def _prune_history(self):
        # Keep last 30 days of history
        cutoff_date = datetime.now() - timedelta(days=30)
        self.risk_history = [
            assessment for assessment in self.risk_history
            if datetime.fromisoformat(assessment['timestamp']) > cutoff_date
        ]

    def get_risk_trend(self, days: int = 7) -> Dict:
        try:
            cutoff_date = datetime.now() - timedelta(days=days)
            recent_history = [
                assessment for assessment in self.risk_history
                if datetime.fromisoformat(assessment['timestamp']) > cutoff_date
            ]

            if not recent_history:
                return {
                    'trend': 'stable',
                    'change': 0.0,
                    'data_points': []
                }

            # Calculate trend
            scores = [assessment['overall_score'] for assessment in recent_history]
            if len(scores) < 2:
                return {
                    'trend': 'stable',
                    'change': 0.0,
                    'data_points': scores
                }

            # Calculate percentage change
            change = ((scores[-1] - scores[0]) / scores[0]) * 100 if scores[0] > 0 else 0

            # Determine trend
            if abs(change) < 5:
                trend = 'stable'
            elif change > 0:
                trend = 'increasing'
            else:
                trend = 'decreasing'

            return {
                'trend': trend,
                'change': change,
                'data_points': scores
            }

        except Exception as e:
            self.logger.error(f"Error calculating risk trend: {str(e)}")
            return {
                'trend': 'unknown',
                'change': 0.0,
                'data_points': []
            } 
