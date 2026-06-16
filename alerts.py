# monitoring/alerts.py
import json
import os
from datetime import datetime
from typing import Dict, List, Callable
from pathlib import Path
from enum import Enum

class AlertSeverity(Enum):
    # Alert severity levels
    INFO = 1
    WARNING = 2
    CRITICAL = 3

class AlertType(Enum):
    # Alert types
    ACCURACY_DROP = "ACCURACY_DROP"
    RECALL_DROP = "RECALL_DROP"
    PRECISION_DROP = "PRECISION_DROP"
    CONFIDENCE_DRIFT = "CONFIDENCE_DRIFT"
    DISTRIBUTION_DRIFT = "DISTRIBUTION_DRIFT"
    HIGH_FALSE_POSITIVES = "HIGH_FALSE_POSITIVES"
    HIGH_FALSE_NEGATIVES = "HIGH_FALSE_NEGATIVES"
    MODEL_RETRAINING_NEEDED = "MODEL_RETRAINING_NEEDED"
    SYSTEM_ERROR = "SYSTEM_ERROR"

class Alert:
    # Single alert object
    
    def __init__(self, alert_type: AlertType, severity: AlertSeverity, 
                 message: str, details: Dict = None):
        self.id = datetime.now().isoformat()
        self.timestamp = self.id
        self.alert_type = alert_type
        self.severity = severity
        self.message = message
        self.details = details or {}
        self.acknowledged = False
    
    def to_dict(self) -> Dict:
        # Convert to dictionary
        return {
            'id': self.id,
            'timestamp': self.timestamp,
            'alert_type': self.alert_type.value,
            'severity': self.severity.name,
            'message': self.message,
            'details': self.details,
            'acknowledged': self.acknowledged
        }
    
    def __str__(self) -> str:
        severity_symbol = "[!!!]" if self.severity == AlertSeverity.CRITICAL else "[!!]" if self.severity == AlertSeverity.WARNING else "[!]"
        return f"{severity_symbol} [{self.alert_type.value}] {self.message}"

class AlertManager:
    # Manage model alerts and notifications
    
    def __init__(self, log_dir: str = "monitoring/logs"):
        self.log_dir = log_dir
        Path(log_dir).mkdir(parents=True, exist_ok=True)
        
        self.alerts_log = os.path.join(log_dir, "alerts.jsonl")
        self.alerts_summary_log = os.path.join(log_dir, "alerts_summary.json")
        self.alerts_history = []
        self.active_alerts = []
        self.alert_callbacks = []
        
        # Alert thresholds
        self.thresholds = {
            'accuracy_min': 0.90,
            'recall_min': 0.85,
            'precision_min': 0.90,
            'fp_rate_max': 0.05,
            'fn_rate_max': 0.10,
            'confidence_drift_threshold': 0.05
        }
    
    def register_callback(self, callback: Callable):
        # Register callback function for alerts
        self.alert_callbacks.append(callback)
    
    def trigger_alert(self, alert: Alert) -> Alert:
        # Trigger an alert
        self.alerts_history.append(alert)
        
        if alert.severity in [AlertSeverity.WARNING, AlertSeverity.CRITICAL]:
            self.active_alerts.append(alert)
        
        self._log_alert(alert)
        
        # Call registered callbacks
        for callback in self.alert_callbacks:
            try:
                callback(alert)
            except Exception as e:
                print(f"[ALERT] Callback error: {e}")
        
        return alert
    
    def check_metrics(self, metrics: Dict) -> List[Alert]:
        # Check metrics and generate alerts
        alerts = []
        
        # Check accuracy
        if metrics.get('accuracy', 1.0) < self.thresholds['accuracy_min']:
            alert = Alert(
                alert_type=AlertType.ACCURACY_DROP,
                severity=AlertSeverity.CRITICAL if metrics['accuracy'] < 0.85 else AlertSeverity.WARNING,
                message=f"Accuracy dropped to {metrics['accuracy']*100:.2f}% (threshold: {self.thresholds['accuracy_min']*100:.2f}%)",
                details={'current': metrics['accuracy'], 'threshold': self.thresholds['accuracy_min']}
            )
            alerts.append(self.trigger_alert(alert))
        
        # Check recall
        if metrics.get('recall', 1.0) < self.thresholds['recall_min']:
            alert = Alert(
                alert_type=AlertType.RECALL_DROP,
                severity=AlertSeverity.CRITICAL,
                message=f"Recall dropped to {metrics['recall']*100:.2f}% (threshold: {self.thresholds['recall_min']*100:.2f}%) - Missing phishing emails!",
                details={'current': metrics['recall'], 'threshold': self.thresholds['recall_min']}
            )
            alerts.append(self.trigger_alert(alert))
        
        # Check precision
        if metrics.get('precision', 1.0) < self.thresholds['precision_min']:
            alert = Alert(
                alert_type=AlertType.PRECISION_DROP,
                severity=AlertSeverity.WARNING,
                message=f"Precision dropped to {metrics['precision']*100:.2f}% (threshold: {self.thresholds['precision_min']*100:.2f}%)",
                details={'current': metrics['precision'], 'threshold': self.thresholds['precision_min']}
            )
            alerts.append(self.trigger_alert(alert))
        
        return alerts
    
    def check_error_rates(self, fp_rate: float, fn_rate: float) -> List[Alert]:
        # Check error rates
        alerts = []
        
        if fp_rate > self.thresholds['fp_rate_max']:
            alert = Alert(
                alert_type=AlertType.HIGH_FALSE_POSITIVES,
                severity=AlertSeverity.WARNING,
                message=f"False positive rate high: {fp_rate*100:.2f}% (threshold: {self.thresholds['fp_rate_max']*100:.2f}%)",
                details={'current': fp_rate, 'threshold': self.thresholds['fp_rate_max']}
            )
            alerts.append(self.trigger_alert(alert))
        
        if fn_rate > self.thresholds['fn_rate_max']:
            alert = Alert(
                alert_type=AlertType.HIGH_FALSE_NEGATIVES,
                severity=AlertSeverity.CRITICAL,
                message=f"False negative rate high: {fn_rate*100:.2f}% (threshold: {self.thresholds['fn_rate_max']*100:.2f}%) - Missing phishing!",
                details={'current': fn_rate, 'threshold': self.thresholds['fn_rate_max']}
            )
            alerts.append(self.trigger_alert(alert))
        
        return alerts
    
    def check_retraining_needed(self, days_since_training: int, 
                               samples_processed: int) -> List[Alert]:
        # Check if model retraining is needed
        alerts = []
        
        if days_since_training > 30:
            alert = Alert(
                alert_type=AlertType.MODEL_RETRAINING_NEEDED,
                severity=AlertSeverity.WARNING,
                message=f"Model not retrained for {days_since_training} days. Consider retraining.",
                details={'days': days_since_training, 'samples': samples_processed}
            )
            alerts.append(self.trigger_alert(alert))
        
        if samples_processed > 100000:
            alert = Alert(
                alert_type=AlertType.MODEL_RETRAINING_NEEDED,
                severity=AlertSeverity.INFO,
                message=f"Model has processed {samples_processed:,} samples. Consider retraining.",
                details={'samples': samples_processed}
            )
            alerts.append(self.trigger_alert(alert))
        
        return alerts
    
    def _log_alert(self, alert: Alert):
        # Log alert to file
        with open(self.alerts_log, 'a') as f:
            f.write(json.dumps(alert.to_dict()) + '\n')
    
    def acknowledge_alert(self, alert_id: str):
        # Mark alert as acknowledged
        for alert in self.active_alerts:
            if alert.id == alert_id:
                alert.acknowledged = True
                break
    
    def get_active_alerts(self) -> List[Alert]:
        # Get unacknowledged alerts
        return [a for a in self.active_alerts if not a.acknowledged]
    
    def get_critical_alerts(self) -> List[Alert]:
        # Get critical severity alerts
        return [a for a in self.active_alerts if a.severity == AlertSeverity.CRITICAL]
    
    def clear_alert(self, alert_id: str):
        # Remove alert from active list
        self.active_alerts = [a for a in self.active_alerts if a.id != alert_id]
    
    def set_threshold(self, threshold_name: str, value: float):
        # Update threshold
        if threshold_name in self.thresholds:
            self.thresholds[threshold_name] = value
            print(f"[ALERT] Threshold {threshold_name} set to {value}")
    
    def get_alerts_summary(self) -> Dict:
        # Get summary of alerts
        active = self.get_active_alerts()
        critical = self.get_critical_alerts()
        
        by_type = {}
        for alert in self.alerts_history[-100:]:  # Last 100 alerts
            alert_type = alert.alert_type.value
            by_type[alert_type] = by_type.get(alert_type, 0) + 1
        
        return {
            'total_alerts': len(self.alerts_history),
            'active_alerts': len(active),
            'critical_alerts': len(critical),
            'alerts_by_type': by_type,
            'recent_alerts': [a.to_dict() for a in self.alerts_history[-5:]]
        }
    
    def save_alerts_summary(self, filepath: str = None):
        # Save alerts summary to file
        if filepath is None:
            filepath = self.alerts_summary_log
        
        summary = self.get_alerts_summary()
        with open(filepath, 'w') as f:
            json.dump(summary, f, indent=2, default=str)
        
        print(f"[ALERT] Alerts summary saved to {filepath}")
        return filepath
    
    def generate_alerts_report(self) -> str:
        # Generate alerts report
        summary = self.get_alerts_summary()
        active = self.get_active_alerts()
        
        report = []
        report.append("=" * 80)
        report.append("ALERTS REPORT")
        report.append("=" * 80)
        
        report.append(f"\nTotal Alerts: {summary['total_alerts']}")
        report.append(f"Active Alerts: {summary['active_alerts']}")
        report.append(f"Critical Alerts: {summary['critical_alerts']}")
        
        if summary['alerts_by_type']:
            report.append(f"\nAlerts by Type:")
            for alert_type, count in sorted(summary['alerts_by_type'].items()):
                report.append(f"  {alert_type}: {count}")
        
        if active:
            report.append(f"\nActive Alerts (requiring action):")
            for i, alert in enumerate(active[:10], 1):
                report.append(f"  {i}. [{alert.severity.name}] {alert.message}")
        else:
            report.append(f"\nNo active alerts. System operating normally.")
        
        report.append("\n" + "=" * 80)
        
        return "\n".join(report)


def create_alert_manager(log_dir: str = "monitoring/logs") -> AlertManager:
    # Factory function to create alert manager
    return AlertManager(log_dir)

def default_alert_callback(alert: Alert):
    # Default callback for alerts (print to console)
    print(f"\n[ALERT] {alert}")
    