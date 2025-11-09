
import time
import psutil
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from collections import defaultdict
from pathlib import Path
import json

try:
    from src.utils.logger import get_logger
except ImportError:
    from src.utils.logger import get_logger


# ==================== Data Classes ====================

@dataclass
class DetectionMetrics:
    true_positives: int = 0
    true_negatives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    total_scans: int = 0
    sensitive_patterns_detected: Dict[str, int] = field(default_factory=dict)
    detection_times: List[float] = field(default_factory=list)
    
    def accuracy(self) -> float:
        total = self.true_positives + self.true_negatives + self.false_positives + self.false_negatives
        if total == 0:
            return 0.0
        return (self.true_positives + self.true_negatives) / total
    
    def precision(self) -> float:
        denominator = self.true_positives + self.false_positives
        if denominator == 0:
            return 0.0
        return self.true_positives / denominator
    
    def recall(self) -> float:
        denominator = self.true_positives + self.false_negatives
        if denominator == 0:
            return 0.0
        return self.true_positives / denominator
    
    def f1_score(self) -> float:
        p = self.precision()
        r = self.recall()
        if p + r == 0:
            return 0.0
        return 2 * (p * r) / (p + r)
    
    def avg_detection_time(self) -> float:
        if not self.detection_times:
            return 0.0
        return sum(self.detection_times) / len(self.detection_times) * 1000


@dataclass
class PreventionMetrics:
    total_attempts: int = 0
    blocked_attempts: int = 0
    allowed_attempts: int = 0
    quarantined_files: int = 0
    policy_enforcements: Dict[str, int] = field(default_factory=dict)
    prevention_success_rate: float = 0.0
    bypass_attempts: int = 0
    bypass_successes: int = 0
    
    def block_rate(self) -> float:
        if self.total_attempts == 0:
            return 0.0
        return (self.blocked_attempts / self.total_attempts) * 100
    
    def robustness_score(self) -> float:
        if self.bypass_attempts == 0:
            return 100.0
        bypass_prevention_rate = 1 - (self.bypass_successes / self.bypass_attempts)
        return bypass_prevention_rate * 100


@dataclass
class PerformanceMetrics:
    cpu_usage: List[float] = field(default_factory=list)
    memory_usage: List[float] = field(default_factory=list)
    disk_io: List[float] = field(default_factory=list)
    monitoring_latency: List[float] = field(default_factory=list)
    events_per_second: List[float] = field(default_factory=list)
    queue_sizes: List[int] = field(default_factory=list)
    dropped_events: int = 0
    total_events: int = 0
    
    def avg_cpu_usage(self) -> float:
        return sum(self.cpu_usage) / len(self.cpu_usage) if self.cpu_usage else 0.0
    
    def avg_memory_usage(self) -> float:
        return sum(self.memory_usage) / len(self.memory_usage) if self.memory_usage else 0.0
    
    def avg_latency(self) -> float:
        return sum(self.monitoring_latency) / len(self.monitoring_latency) if self.monitoring_latency else 0.0
    
    def throughput(self) -> float:
        return sum(self.events_per_second) / len(self.events_per_second) if self.events_per_second else 0.0
    
    def event_loss_rate(self) -> float:
        if self.total_events == 0:
            return 0.0
        return (self.dropped_events / self.total_events) * 100


@dataclass
class AlertingMetrics:
    total_alerts: int = 0
    critical_alerts: int = 0
    high_alerts: int = 0
    medium_alerts: int = 0
    low_alerts: int = 0
    alerts_sent: int = 0
    alerts_failed: int = 0
    avg_alert_delivery_time: float = 0.0
    false_alarm_rate: float = 0.0
    alert_response_times: List[float] = field(default_factory=list)
    
    def delivery_success_rate(self) -> float:
        total = self.alerts_sent + self.alerts_failed
        if total == 0:
            return 0.0
        return (self.alerts_sent / total) * 100
    
    def avg_response_time(self) -> float:
        if not self.alert_response_times:
            return 0.0
        return sum(self.alert_response_times) / len(self.alert_response_times)


@dataclass
class ReportingMetrics:
    total_reports: int = 0
    pdf_reports: int = 0
    csv_reports: int = 0
    report_generation_times: List[float] = field(default_factory=list)
    report_sizes: List[int] = field(default_factory=list)
    failed_reports: int = 0
    reports_by_type: Dict[str, int] = field(default_factory=dict)
    
    def success_rate(self) -> float:
        total = self.total_reports + self.failed_reports
        if total == 0:
            return 0.0
        return (self.total_reports / total) * 100
    
    def avg_generation_time(self) -> float:
        if not self.report_generation_times:
            return 0.0
        return sum(self.report_generation_times) / len(self.report_generation_times)
    
    def avg_report_size(self) -> float:
        if not self.report_sizes:
            return 0.0
        return sum(self.report_sizes) / len(self.report_sizes) / (1024 * 1024)


@dataclass
class CodeQualityMetrics:
    total_modules: int = 0
    security_compliant_modules: int = 0
    code_coverage: float = 0.0
    cyclomatic_complexity: float = 0.0
    security_vulnerabilities: int = 0
    code_smells: int = 0
    technical_debt_hours: float = 0.0
    documentation_coverage: float = 0.0
    
    def compliance_rate(self) -> float:
        if self.total_modules == 0:
            return 0.0
        return (self.security_compliant_modules / self.total_modules) * 100
    
    def quality_score(self) -> float:
        # Weighted average of different factors
        coverage_score = self.code_coverage
        complexity_score = max(0, 100 - (self.cyclomatic_complexity - 10) * 5)
        security_score = max(0, 100 - self.security_vulnerabilities * 10)
        doc_score = self.documentation_coverage
        
        weights = [0.3, 0.2, 0.3, 0.2]  # coverage, complexity, security, docs
        scores = [coverage_score, complexity_score, security_score, doc_score]
        
        return sum(w * s for w, s in zip(weights, scores))


@dataclass
class DashboardMetrics:
    total_features: int = 0
    working_features: int = 0
    response_time_ms: List[float] = field(default_factory=list)
    ui_errors: int = 0
    user_actions: int = 0
    successful_actions: int = 0
    data_refresh_rate: float = 0.0
    usability_score: float = 0.0
    
    def feature_completeness(self) -> float:
        if self.total_features == 0:
            return 0.0
        return (self.working_features / self.total_features) * 100
    
    def avg_response_time(self) -> float:
        if not self.response_time_ms:
            return 0.0
        return sum(self.response_time_ms) / len(self.response_time_ms)
    
    def action_success_rate(self) -> float:
        if self.user_actions == 0:
            return 0.0
        return (self.successful_actions / self.user_actions) * 100


# ==================== Main Evaluation System ====================

class EvaluationMetricsSystem:
    
    def __init__(self):
        self.logger = get_logger(__name__)
        
        # Metrics containers
        self.detection = DetectionMetrics()
        self.prevention = PreventionMetrics()
        self.performance = PerformanceMetrics()
        self.alerting = AlertingMetrics()
        self.reporting = ReportingMetrics()
        self.code_quality = CodeQualityMetrics()
        self.dashboard = DashboardMetrics()
        
        # Performance monitoring
        self.monitoring_active = False
        self.monitor_thread = None
        
        # Evaluation history
        self.evaluation_history: List[Dict] = []
        
        self.logger.info("Evaluation Metrics System initialized")
    
    # ==================== Detection Accuracy ====================
    
    def record_detection(self, is_sensitive: bool, detected_as_sensitive: bool, 
                        detection_time: float, pattern_type: Optional[str] = None):
        self.detection.total_scans += 1
        self.detection.detection_times.append(detection_time)
        
        if is_sensitive and detected_as_sensitive:
            self.detection.true_positives += 1
        elif not is_sensitive and not detected_as_sensitive:
            self.detection.true_negatives += 1
        elif not is_sensitive and detected_as_sensitive:
            self.detection.false_positives += 1
        else:  # is_sensitive and not detected_as_sensitive
            self.detection.false_negatives += 1
        
        if pattern_type and detected_as_sensitive:
            self.detection.sensitive_patterns_detected[pattern_type] = \
                self.detection.sensitive_patterns_detected.get(pattern_type, 0) + 1
    
    def get_detection_accuracy_report(self) -> Dict:
        return {
            'accuracy': self.detection.accuracy(),
            'precision': self.detection.precision(),
            'recall': self.detection.recall(),
            'f1_score': self.detection.f1_score(),
            'avg_detection_time_ms': self.detection.avg_detection_time(),
            'total_scans': self.detection.total_scans,
            'confusion_matrix': {
                'true_positives': self.detection.true_positives,
                'true_negatives': self.detection.true_negatives,
                'false_positives': self.detection.false_positives,
                'false_negatives': self.detection.false_negatives
            },
            'pattern_distribution': dict(self.detection.sensitive_patterns_detected)
        }
    
    # ==================== Prevention Robustness ====================
    
    def record_prevention_attempt(self, was_blocked: bool, policy_name: str,
                                  was_bypass_attempt: bool = False,
                                  bypass_successful: bool = False):
        self.prevention.total_attempts += 1
        
        if was_blocked:
            self.prevention.blocked_attempts += 1
        else:
            self.prevention.allowed_attempts += 1
        
        self.prevention.policy_enforcements[policy_name] = \
            self.prevention.policy_enforcements.get(policy_name, 0) + 1
        
        if was_bypass_attempt:
            self.prevention.bypass_attempts += 1
            if bypass_successful:
                self.prevention.bypass_successes += 1
    
    def record_quarantine(self):
        self.prevention.quarantined_files += 1
    
    def get_prevention_report(self) -> Dict:
        return {
            'block_rate': self.prevention.block_rate(),
            'robustness_score': self.prevention.robustness_score(),
            'total_attempts': self.prevention.total_attempts,
            'blocked': self.prevention.blocked_attempts,
            'allowed': self.prevention.allowed_attempts,
            'quarantined': self.prevention.quarantined_files,
            'policy_enforcement': dict(self.prevention.policy_enforcements),
            'bypass_prevention': {
                'attempts': self.prevention.bypass_attempts,
                'prevented': self.prevention.bypass_attempts - self.prevention.bypass_successes,
                'success_rate': self.prevention.robustness_score()
            }
        }
    
    # ==================== Performance Monitoring ====================
    
    def start_performance_monitoring(self, interval: float = 1.0):
        if self.monitoring_active:
            return
        
        self.monitoring_active = True
        self.monitor_thread = threading.Thread(
            target=self._performance_monitor_loop,
            args=(interval,),
            daemon=True
        )
        self.monitor_thread.start()
        self.logger.info("Performance monitoring started")
    
    def stop_performance_monitoring(self):
        self.monitoring_active = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        self.logger.info("Performance monitoring stopped")
    
    def _performance_monitor_loop(self, interval: float):
        process = psutil.Process()
        
        while self.monitoring_active:
            try:
                # CPU usage
                cpu_percent = process.cpu_percent(interval=0.1)
                self.performance.cpu_usage.append(cpu_percent)
                
                # Memory usage
                memory_info = process.memory_info()
                memory_mb = memory_info.rss / (1024 * 1024)
                self.performance.memory_usage.append(memory_mb)
                
                # Disk I/O
                try:
                    io_counters = process.io_counters()
                    disk_io = (io_counters.read_bytes + io_counters.write_bytes) / (1024 * 1024)
                    self.performance.disk_io.append(disk_io)
                except:
                    pass
                
                time.sleep(interval)
                
            except Exception as e:
                self.logger.error(f"Error in performance monitoring: {e}")
    
    def record_monitoring_event(self, latency: float):
        self.performance.total_events += 1
        self.performance.monitoring_latency.append(latency)
    
    def record_event_throughput(self, events_per_second: float):
        self.performance.events_per_second.append(events_per_second)
    
    def get_performance_report(self) -> Dict:
        return {
            'avg_cpu_usage': self.performance.avg_cpu_usage(),
            'avg_memory_mb': self.performance.avg_memory_usage(),
            'avg_latency_ms': self.performance.avg_latency(),
            'throughput_eps': self.performance.throughput(),
            'event_loss_rate': self.performance.event_loss_rate(),
            'total_events': self.performance.total_events,
            'dropped_events': self.performance.dropped_events,
            'resource_usage': {
                'peak_cpu': max(self.performance.cpu_usage) if self.performance.cpu_usage else 0,
                'peak_memory_mb': max(self.performance.memory_usage) if self.performance.memory_usage else 0
            }
        }
    
    # ==================== Alerting Effectiveness ====================
    
    def record_alert(self, severity: str, delivery_time: float, 
                    delivered: bool, response_time: Optional[float] = None):
        self.alerting.total_alerts += 1
        
        severity_map = {
            'CRITICAL': 'critical_alerts',
            'HIGH': 'high_alerts',
            'MEDIUM': 'medium_alerts',
            'LOW': 'low_alerts'
        }
        
        if severity in severity_map:
            setattr(self.alerting, severity_map[severity], 
                   getattr(self.alerting, severity_map[severity]) + 1)
        
        if delivered:
            self.alerting.alerts_sent += 1
        else:
            self.alerting.alerts_failed += 1
        
        if response_time:
            self.alerting.alert_response_times.append(response_time)
    
    def get_alerting_report(self) -> Dict:
        return {
            'total_alerts': self.alerting.total_alerts,
            'delivery_success_rate': self.alerting.delivery_success_rate(),
            'avg_response_time_min': self.alerting.avg_response_time(),
            'severity_distribution': {
                'critical': self.alerting.critical_alerts,
                'high': self.alerting.high_alerts,
                'medium': self.alerting.medium_alerts,
                'low': self.alerting.low_alerts
            },
            'delivery_stats': {
                'sent': self.alerting.alerts_sent,
                'failed': self.alerting.alerts_failed
            }
        }
    
    # ==================== Reporting Quality ====================
    
    def record_report_generation(self, report_type: str, format: str,
                                 generation_time: float, size_bytes: int,
                                 success: bool):
        if success:
            self.reporting.total_reports += 1
            self.reporting.report_generation_times.append(generation_time)
            self.reporting.report_sizes.append(size_bytes)
            self.reporting.reports_by_type[report_type] = \
                self.reporting.reports_by_type.get(report_type, 0) + 1
            
            if format.lower() == 'pdf':
                self.reporting.pdf_reports += 1
            elif format.lower() == 'csv':
                self.reporting.csv_reports += 1
        else:
            self.reporting.failed_reports += 1
    
    def get_reporting_report(self) -> Dict:
        return {
            'total_reports': self.reporting.total_reports,
            'success_rate': self.reporting.success_rate(),
            'avg_generation_time_sec': self.reporting.avg_generation_time(),
            'avg_size_mb': self.reporting.avg_report_size(),
            'format_distribution': {
                'pdf': self.reporting.pdf_reports,
                'csv': self.reporting.csv_reports
            },
            'type_distribution': dict(self.reporting.reports_by_type),
            'failed_reports': self.reporting.failed_reports
        }
    
    # ==================== Code Quality ====================
    
    def set_code_quality_metrics(self, total_modules: int, compliant_modules: int,
                                 coverage: float, complexity: float,
                                 vulnerabilities: int, documentation: float):
        self.code_quality.total_modules = total_modules
        self.code_quality.security_compliant_modules = compliant_modules
        self.code_quality.code_coverage = coverage
        self.code_quality.cyclomatic_complexity = complexity
        self.code_quality.security_vulnerabilities = vulnerabilities
        self.code_quality.documentation_coverage = documentation
    
    def get_code_quality_report(self) -> Dict:
        return {
            'overall_quality_score': self.code_quality.quality_score(),
            'security_compliance_rate': self.code_quality.compliance_rate(),
            'code_coverage': self.code_quality.code_coverage,
            'cyclomatic_complexity': self.code_quality.cyclomatic_complexity,
            'security_vulnerabilities': self.code_quality.security_vulnerabilities,
            'documentation_coverage': self.code_quality.documentation_coverage,
            'modules': {
                'total': self.code_quality.total_modules,
                'compliant': self.code_quality.security_compliant_modules
            }
        }
    
    # ==================== Dashboard Quality ====================
    
    def record_dashboard_action(self, success: bool, response_time_ms: float):
        self.dashboard.user_actions += 1
        if success:
            self.dashboard.successful_actions += 1
        else:
            self.dashboard.ui_errors += 1
        
        self.dashboard.response_time_ms.append(response_time_ms)
    
    def set_dashboard_metrics(self, total_features: int, working_features: int,
                             refresh_rate: float, usability_score: float):
        self.dashboard.total_features = total_features
        self.dashboard.working_features = working_features
        self.dashboard.data_refresh_rate = refresh_rate
        self.dashboard.usability_score = usability_score
    
    def get_dashboard_report(self) -> Dict:
        return {
            'feature_completeness': self.dashboard.feature_completeness(),
            'avg_response_time_ms': self.dashboard.avg_response_time(),
            'action_success_rate': self.dashboard.action_success_rate(),
            'ui_errors': self.dashboard.ui_errors,
            'total_actions': self.dashboard.user_actions,
            'data_refresh_rate_sec': self.dashboard.data_refresh_rate,
            'usability_score': self.dashboard.usability_score
        }
    
    # ==================== Comprehensive Evaluation ====================
    
    def generate_comprehensive_evaluation(self) -> Dict:
        evaluation = {
            'timestamp': datetime.now().isoformat(),
            'detection_accuracy': self.get_detection_accuracy_report(),
            'prevention_robustness': self.get_prevention_report(),
            'performance': self.get_performance_report(),
            'alerting_effectiveness': self.get_alerting_report(),
            'reporting_quality': self.get_reporting_report(),
            'code_quality': self.get_code_quality_report(),
            'dashboard_quality': self.get_dashboard_report()
        }
        
        # Calculate overall system score
        evaluation['overall_score'] = self._calculate_overall_score(evaluation)
        
        # Save to history
        self.evaluation_history.append(evaluation)
        
        return evaluation
    
    def _calculate_overall_score(self, evaluation: Dict) -> float:
        weights = {
            'detection_accuracy': 0.25,
            'prevention_robustness': 0.20,
            'performance': 0.15,
            'alerting_effectiveness': 0.15,
            'reporting_quality': 0.10,
            'code_quality': 0.10,
            'dashboard_quality': 0.05
        }
        
        scores = {
            'detection_accuracy': evaluation['detection_accuracy']['f1_score'] * 100,
            'prevention_robustness': evaluation['prevention_robustness']['robustness_score'],
            'performance': max(0, 100 - evaluation['performance']['avg_latency_ms']),
            'alerting_effectiveness': evaluation['alerting_effectiveness']['delivery_success_rate'],
            'reporting_quality': evaluation['reporting_quality']['success_rate'],
            'code_quality': evaluation['code_quality']['overall_quality_score'],
            'dashboard_quality': evaluation['dashboard_quality']['feature_completeness']
        }
        
        overall = sum(weights[key] * scores[key] for key in weights.keys())
        return round(overall, 2)
    
    def export_evaluation(self, filepath: str):
        evaluation = self.generate_comprehensive_evaluation()
        
        with open(filepath, 'w') as f:
            json.dump(evaluation, f, indent=2)
        
        self.logger.info(f"Evaluation exported to {filepath}")
        return filepath
    
    def print_summary(self):
        eval_data = self.generate_comprehensive_evaluation()
        
        print("\n" + "="*80)
        print("SECYREVAULT DLP SYSTEM - EVALUATION METRICS SUMMARY")
        print("="*80)
        
        print(f"\n{'Overall System Score:':<40} {eval_data['overall_score']:.2f}/100")
        
        print(f"\n{'1. DETECTION ACCURACY':<40}")
        print(f"   {'- Accuracy:':<38} {eval_data['detection_accuracy']['accuracy']:.2%}")
        print(f"   {'- Precision:':<38} {eval_data['detection_accuracy']['precision']:.2%}")
        print(f"   {'- Recall:':<38} {eval_data['detection_accuracy']['recall']:.2%}")
        print(f"   {'- F1 Score:':<38} {eval_data['detection_accuracy']['f1_score']:.2%}")
        print(f"   {'- Avg Detection Time:':<38} {eval_data['detection_accuracy']['avg_detection_time_ms']:.2f}ms")
        
        print(f"\n{'2. PREVENTION ROBUSTNESS':<40}")
        print(f"   {'- Block Rate:':<38} {eval_data['prevention_robustness']['block_rate']:.2f}%")
        print(f"   {'- Robustness Score:':<38} {eval_data['prevention_robustness']['robustness_score']:.2f}/100")
        print(f"   {'- Total Attempts:':<38} {eval_data['prevention_robustness']['total_attempts']}")
        print(f"   {'- Quarantined Files:':<38} {eval_data['prevention_robustness']['quarantined']}")
        
        print(f"\n{'3. PERFORMANCE':<40}")
        print(f"   {'- Avg CPU Usage:':<38} {eval_data['performance']['avg_cpu_usage']:.2f}%")
        print(f"   {'- Avg Memory Usage:':<38} {eval_data['performance']['avg_memory_mb']:.2f}MB")
        print(f"   {'- Avg Latency:':<38} {eval_data['performance']['avg_latency_ms']:.2f}ms")
        print(f"   {'- Throughput:':<38} {eval_data['performance']['throughput_eps']:.2f} events/sec")
        
        print(f"\n{'4. ALERTING EFFECTIVENESS':<40}")
        print(f"   {'- Delivery Success Rate:':<38} {eval_data['alerting_effectiveness']['delivery_success_rate']:.2f}%")
        print(f"   {'- Total Alerts:':<38} {eval_data['alerting_effectiveness']['total_alerts']}")
        print(f"   {'- Avg Response Time:':<38} {eval_data['alerting_effectiveness']['avg_response_time_min']:.2f} min")
        
        print(f"\n{'5. REPORTING QUALITY':<40}")
        print(f"   {'- Success Rate:':<38} {eval_data['reporting_quality']['success_rate']:.2f}%")
        print(f"   {'- Total Reports:':<38} {eval_data['reporting_quality']['total_reports']}")
        print(f"   {'- Avg Generation Time:':<38} {eval_data['reporting_quality']['avg_generation_time_sec']:.2f}s")
        
        print(f"\n{'6. CODE QUALITY':<40}")
        print(f"   {'- Overall Quality Score:':<38} {eval_data['code_quality']['overall_quality_score']:.2f}/100")
        print(f"   {'- Security Compliance:':<38} {eval_data['code_quality']['security_compliance_rate']:.2f}%")
        print(f"   {'- Code Coverage:':<38} {eval_data['code_quality']['code_coverage']:.2f}%")
        
        print(f"\n{'7. DASHBOARD QUALITY':<40}")
        print(f"   {'- Feature Completeness:':<38} {eval_data['dashboard_quality']['feature_completeness']:.2f}%")
        print(f"   {'- Action Success Rate:':<38} {eval_data['dashboard_quality']['action_success_rate']:.2f}%")
        print(f"   {'- Avg Response Time:':<38} {eval_data['dashboard_quality']['avg_response_time_ms']:.2f}ms")
        
        print("\n" + "="*80)


# ==================== Helper Functions ====================

def create_evaluation_system() -> EvaluationMetricsSystem:
    return EvaluationMetricsSystem()
