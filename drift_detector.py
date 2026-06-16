# monitoring/drift_detector.py
import numpy as np
import json
import os
from datetime import datetime
from typing import Dict, List, Tuple
from pathlib import Path

class DriftDetector:
    # Detect model performance degradation and data drift
    
    def __init__(self, baseline_metrics: Dict = None, drift_log_dir: str = "monitoring/logs"):
        self.baseline_metrics = baseline_metrics or {}
        self.drift_log_dir = drift_log_dir
        Path(drift_log_dir).mkdir(parents=True, exist_ok=True)
        
        self.drift_log = os.path.join(drift_log_dir, "drift_alerts.jsonl")
        self.drift_history_log = os.path.join(drift_log_dir, "drift_history.json")
        self.drift_history = []
        
        # Thresholds for drift detection
        self.accuracy_threshold = 0.02  # Alert if accuracy drops >2%
        self.precision_threshold = 0.02
        self.recall_threshold = 0.03
        self.confidence_threshold = 0.05  # Alert if avg confidence changes >5%
    
    def set_baseline(self, baseline_metrics: Dict):
        # Set baseline metrics for comparison
        self.baseline_metrics = baseline_metrics
        print("[DRIFT] Baseline metrics set")
    
    def detect_metric_drift(self, current_metrics: Dict) -> Dict:
        # Detect drift in model metrics
        if not self.baseline_metrics:
            print("[DRIFT] No baseline set. Cannot detect drift.")
            return {'has_drift': False, 'alerts': []}
        
        alerts = []
        has_drift = False
        
        # Check accuracy
        if 'accuracy' in self.baseline_metrics and 'accuracy' in current_metrics:
            baseline_acc = self.baseline_metrics['accuracy']
            current_acc = current_metrics['accuracy']
            drift = baseline_acc - current_acc
            
            if drift > self.accuracy_threshold:
                alerts.append({
                    'type': 'ACCURACY_DRIFT',
                    'severity': 'HIGH' if drift > 0.05 else 'MEDIUM',
                    'baseline': baseline_acc,
                    'current': current_acc,
                    'drift': drift,
                    'message': f'Accuracy dropped {drift*100:.2f}% (baseline: {baseline_acc*100:.2f}% -> current: {current_acc*100:.2f}%)'
                })
                has_drift = True
        
        # Check precision
        if 'precision' in self.baseline_metrics and 'precision' in current_metrics:
            baseline_prec = self.baseline_metrics['precision']
            current_prec = current_metrics['precision']
            drift = baseline_prec - current_prec
            
            if drift > self.precision_threshold:
                alerts.append({
                    'type': 'PRECISION_DRIFT',
                    'severity': 'MEDIUM',
                    'baseline': baseline_prec,
                    'current': current_prec,
                    'drift': drift,
                    'message': f'Precision dropped {drift*100:.2f}%'
                })
                has_drift = True
        
        # Check recall
        if 'recall' in self.baseline_metrics and 'recall' in current_metrics:
            baseline_rec = self.baseline_metrics['recall']
            current_rec = current_metrics['recall']
            drift = baseline_rec - current_rec
            
            if drift > self.recall_threshold:
                alerts.append({
                    'type': 'RECALL_DRIFT',
                    'severity': 'HIGH',
                    'baseline': baseline_rec,
                    'current': current_rec,
                    'drift': drift,
                    'message': f'Recall dropped {drift*100:.2f}% - Missing more phishing emails!'
                })
                has_drift = True
        
        drift_result = {
            'timestamp': datetime.now().isoformat(),
            'has_drift': has_drift,
            'alerts': alerts,
            'metrics_compared': list(current_metrics.keys())
        }
        
        self.drift_history.append(drift_result)
        
        if has_drift:
            self._log_drift_alert(drift_result)
        
        return drift_result
    
    def detect_confidence_drift(self, current_confidences: List[float], 
                               baseline_mean_confidence: float = 0.95) -> Dict:
        # Detect drift in model confidence
        if not current_confidences:
            return {'has_drift': False, 'reason': 'No confidences provided'}
        
        current_mean = np.mean(current_confidences)
        current_std = np.std(current_confidences)
        
        drift = abs(baseline_mean_confidence - current_mean)
        
        alert = {
            'timestamp': datetime.now().isoformat(),
            'baseline_confidence': baseline_mean_confidence,
            'current_confidence': current_mean,
            'current_std': current_std,
            'drift': drift,
            'has_drift': drift > self.confidence_threshold,
            'interpretation': None
        }
        
        if drift > self.confidence_threshold:
            if current_mean < baseline_mean_confidence:
                alert['interpretation'] = 'Model is LESS confident - may have encountered unfamiliar emails'
            else:
                alert['interpretation'] = 'Model is MORE confident - may be overconfident'
            
            self._log_drift_alert(alert)
        
        return alert
    
    def detect_distribution_drift(self, current_distribution: Dict, 
                                 baseline_distribution: Dict) -> Dict:
        # Detect drift in predicted class distribution
        alerts = []
        has_drift = False
        
        baseline_phishing_ratio = baseline_distribution.get('phishing_ratio', 0.1)
        current_phishing_ratio = current_distribution.get('phishing_ratio', 0)
        
        drift = abs(baseline_phishing_ratio - current_phishing_ratio)
        
        if drift > 0.1:  # 10% threshold
            alerts.append({
                'type': 'DISTRIBUTION_DRIFT',
                'severity': 'MEDIUM',
                'baseline_phishing_ratio': baseline_phishing_ratio,
                'current_phishing_ratio': current_phishing_ratio,
                'drift': drift,
                'message': f'Phishing ratio changed from {baseline_phishing_ratio*100:.1f}% to {current_phishing_ratio*100:.1f}%'
            })
            has_drift = True
        
        result = {
            'timestamp': datetime.now().isoformat(),
            'has_drift': has_drift,
            'alerts': alerts,
            'baseline_distribution': baseline_distribution,
            'current_distribution': current_distribution
        }
        
        if has_drift:
            self._log_drift_alert(result)
        
        return result
    
    def _log_drift_alert(self, alert: Dict):
        # Log drift alert to file
        with open(self.drift_log, 'a') as f:
            f.write(json.dumps(alert) + '\n')
    
    def get_drift_history(self, limit: int = None) -> List[Dict]:
        # Get drift history
        if limit:
            return self.drift_history[-limit:]
        return self.drift_history
    
    def save_drift_history(self, filepath: str = None):
        # Save drift history to file
        if filepath is None:
            filepath = self.drift_history_log
        
        with open(filepath, 'w') as f:
            json.dump(self.drift_history, f, indent=2, default=str)
        
        print(f"[DRIFT] Drift history saved to {filepath}")
        return filepath
    
    def generate_drift_report(self) -> str:
        # Generate drift analysis report
        report = []
        report.append("=" * 80)
        report.append("MODEL DRIFT DETECTION REPORT")
        report.append("=" * 80)
        
        if not self.drift_history:
            report.append("\nNo drift detected. Model performance is stable.")
            return "\n".join(report)
        
        total_checks = len(self.drift_history)
        drift_detected = sum(1 for d in self.drift_history if d.get('has_drift', False))
        
        report.append(f"\nTotal Checks: {total_checks}")
        report.append(f"Drift Events: {drift_detected}")
        report.append(f"Stability Rate: {(1 - drift_detected/total_checks)*100:.1f}%")
        
        report.append(f"\nMost Recent Checks:")
        for i, drift_check in enumerate(self.drift_history[-5:], 1):
            status = "DRIFT" if drift_check.get('has_drift') else "STABLE"
            report.append(f"  {i}. {status} - {drift_check.get('timestamp', 'N/A')}")
            
            if drift_check.get('alerts'):
                for alert in drift_check['alerts']:
                    report.append(f"     Alert: {alert.get('message', 'N/A')}")
        
        report.append("\n" + "=" * 80)
        
        return "\n".join(report)
    
    def set_thresholds(self, accuracy: float = None, precision: float = None,
                      recall: float = None, confidence: float = None):
        # Adjust drift detection thresholds
        if accuracy is not None:
            self.accuracy_threshold = accuracy
        if precision is not None:
            self.precision_threshold = precision
        if recall is not None:
            self.recall_threshold = recall
        if confidence is not None:
            self.confidence_threshold = confidence
        
        print("[DRIFT] Thresholds updated")


def create_detector(baseline_metrics: Dict = None) -> DriftDetector:
    # Factory function to create drift detector
    return DriftDetector(baseline_metrics)
