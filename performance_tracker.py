# monitoring/performance_tracker.py
import json
import os
from datetime import datetime
from typing import Dict, List, Any
import numpy as np
from pathlib import Path

class PerformanceTracker:
    # Track model predictions and performance metrics over time
    
    def __init__(self, log_dir: str = "monitoring/logs"):
        self.log_dir = log_dir
        Path(log_dir).mkdir(parents=True, exist_ok=True)
        
        self.predictions_log = os.path.join(log_dir, "predictions.jsonl")
        self.metrics_log = os.path.join(log_dir, "metrics.json")
        self.session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        self.predictions = []
        self.metrics = {
            'session_id': self.session_id,
            'start_time': datetime.now().isoformat(),
            'predictions_count': 0,
            'accuracy': None,
            'precision': None,
            'recall': None,
            'f1_score': None,
        }
    
    def log_prediction(self, email_id: str, subject: str, body: str, 
                      predicted_label: int, confidence: float, 
                      actual_label: int = None, metadata: Dict = None):
        # Log a single prediction
        prediction = {
            'timestamp': datetime.now().isoformat(),
            'email_id': email_id,
            'subject': subject[:100],
            'body_preview': body[:100],
            'predicted_label': int(predicted_label),
            'confidence': float(confidence),
            'actual_label': actual_label,
            'correct': predicted_label == actual_label if actual_label is not None else None,
            'metadata': metadata or {}
        }
        
        self.predictions.append(prediction)
        
        with open(self.predictions_log, 'a') as f:
            f.write(json.dumps(prediction) + '\n')
        
        return prediction
    
    def log_batch_predictions(self, predictions_list: List[Dict]):
        # Log multiple predictions at once
        for pred in predictions_list:
            self.log_prediction(
                email_id=pred.get('email_id', 'unknown'),
                subject=pred.get('subject', ''),
                body=pred.get('body', ''),
                predicted_label=pred['predicted_label'],
                confidence=pred['confidence'],
                actual_label=pred.get('actual_label'),
                metadata=pred.get('metadata')
            )
        
        return len(predictions_list)
    
    def calculate_metrics(self):
        # Calculate performance metrics from logged predictions
        if not self.predictions:
            print("[TRACKER] No predictions logged yet")
            return None
        
        correct_preds = []
        predicted_labels = []
        actual_labels = []
        
        for pred in self.predictions:
            if pred['correct'] is not None:
                correct_preds.append(pred['correct'])
                predicted_labels.append(pred['predicted_label'])
                actual_labels.append(pred['actual_label'])
        
        if not correct_preds:
            print("[TRACKER] No labeled predictions available")
            return None
        
        accuracy = np.mean(correct_preds)
        
        # Calculate precision
        tp = sum(1 for p, a in zip(predicted_labels, actual_labels) 
                if p == 1 and a == 1)
        fp = sum(1 for p, a in zip(predicted_labels, actual_labels) 
                if p == 1 and a == 0)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        
        # Calculate recall
        fn = sum(1 for p, a in zip(predicted_labels, actual_labels) 
                if p == 0 and a == 1)
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        
        # Calculate F1
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
        
        self.metrics['predictions_count'] = len(self.predictions)
        self.metrics['accuracy'] = float(accuracy)
        self.metrics['precision'] = float(precision)
        self.metrics['recall'] = float(recall)
        self.metrics['f1_score'] = float(f1)
        self.metrics['end_time'] = datetime.now().isoformat()
        
        # Save metrics to file
        self.save_metrics()
        
        return self.metrics
    
    def get_recent_predictions(self, n: int = 10):
        # Get last N predictions
        return self.predictions[-n:]
    
    def get_confidence_distribution(self):
        # Get distribution of model confidence scores
        if not self.predictions:
            return None
        
        confidences = [p['confidence'] for p in self.predictions]
        
        return {
            'mean': np.mean(confidences),
            'std': np.std(confidences),
            'min': np.min(confidences),
            'max': np.max(confidences),
            'median': np.median(confidences),
            'q25': np.percentile(confidences, 25),
            'q75': np.percentile(confidences, 75),
        }
    
    def get_class_distribution(self):
        # Distribution of predicted classes
        if not self.predictions:
            return None
        
        legitimate = sum(1 for p in self.predictions if p['predicted_label'] == 0)
        phishing = sum(1 for p in self.predictions if p['predicted_label'] == 1)
        
        return {
            'legitimate': legitimate,
            'phishing': phishing,
            'total': len(self.predictions),
            'phishing_ratio': phishing / len(self.predictions) if self.predictions else 0
        }
    
    def save_metrics(self):
        # Save metrics to file
        with open(self.metrics_log, 'w') as f:
            json.dump(self.metrics, f, indent=2)
        
        print(f"[TRACKER] Metrics saved to {self.metrics_log}")
        return self.metrics_log
    
    def generate_report(self):
        # Generate text report of metrics
        metrics = self.calculate_metrics()
        
        report = []
        report.append("=" * 80)
        report.append("PERFORMANCE TRACKING REPORT")
        report.append("=" * 80)
        report.append(f"\nSession ID: {self.session_id}")
        report.append(f"Start Time: {self.metrics['start_time']}")
        report.append(f"End Time: {self.metrics.get('end_time', 'N/A')}")
        
        report.append(f"\nTotal Predictions: {self.metrics['predictions_count']}")
        
        if metrics:
            report.append(f"Accuracy:  {metrics['accuracy'] * 100:.2f}%")
            report.append(f"Precision: {metrics['precision'] * 100:.2f}%")
            report.append(f"Recall:    {metrics['recall'] * 100:.2f}%")
            report.append(f"F1-Score:  {metrics['f1_score']:.4f}")
        
        # Confidence distribution
        conf_dist = self.get_confidence_distribution()
        if conf_dist:
            report.append(f"\nConfidence Distribution:")
            report.append(f"  Mean:   {conf_dist['mean']:.3f}")
            report.append(f"  Std:    {conf_dist['std']:.3f}")
            report.append(f"  Min:    {conf_dist['min']:.3f}")
            report.append(f"  Max:    {conf_dist['max']:.3f}")
            report.append(f"  Median: {conf_dist['median']:.3f}")
            report.append(f"  Q25:    {conf_dist['q25']:.3f}")
            report.append(f"  Q75:    {conf_dist['q75']:.3f}")
        
        # Class distribution
        class_dist = self.get_class_distribution()
        if class_dist:
            report.append(f"\nPredicted Class Distribution:")
            report.append(f"  Legitimate: {class_dist['legitimate']} ({class_dist['legitimate']/class_dist['total']*100:.1f}%)")
            report.append(f"  Phishing:   {class_dist['phishing']} ({class_dist['phishing']/class_dist['total']*100:.1f}%)")
        
        report.append("\n" + "=" * 80)
        
        return "\n".join(report)


def create_tracker(log_dir: str = "monitoring/logs") -> PerformanceTracker:
    # Factory function to create tracker
    return PerformanceTracker(log_dir)
