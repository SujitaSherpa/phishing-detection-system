# monitoring/dashboard.py
import json
import os
from datetime import datetime, timedelta
from typing import Dict, List, Any
from pathlib import Path

class RealtimeDashboard:
    # Real-time monitoring dashboard
    
    def __init__(self, metrics_dir: str = "monitoring/logs"):
        self.metrics_dir = metrics_dir
        Path(metrics_dir).mkdir(parents=True, exist_ok=True)
        
        self.dashboard_state = {
            'last_updated': None,
            'current_session': None,
            'metrics_24h': [],
            'metrics_7d': [],
            'alerts': [],
            'system_status': 'HEALTHY'
        }
    
    def update_dashboard(self, current_metrics: Dict, drift_alerts: List[Dict] = None):
        # Update dashboard with current metrics
        timestamp = datetime.now()
        
        dashboard_entry = {
            'timestamp': timestamp.isoformat(),
            'metrics': current_metrics,
            'drift_alerts': drift_alerts or [],
            'status': self._determine_status(current_metrics, drift_alerts)
        }
        
        self.dashboard_state['last_updated'] = timestamp.isoformat()
        self.dashboard_state['current_session'] = dashboard_entry
        
        # Add to history
        self.dashboard_state['metrics_24h'].append(dashboard_entry)
        
        # Keep only last 24 hours
        cutoff_time = timestamp - timedelta(hours=24)
        self.dashboard_state['metrics_24h'] = [
            m for m in self.dashboard_state['metrics_24h']
            if datetime.fromisoformat(m['timestamp']) > cutoff_time
        ]
        
        # Update alerts
        if drift_alerts:
            self.dashboard_state['alerts'].extend(drift_alerts)
            self.dashboard_state['alerts'] = self.dashboard_state['alerts'][-20:]  # Keep last 20
        
        return dashboard_entry
    
    def _determine_status(self, metrics: Dict, drift_alerts: List[Dict] = None) -> str:
        # Determine system status based on metrics
        status = 'HEALTHY'
        
        # Check for critical drift alerts
        if drift_alerts:
            for alert in drift_alerts:
                if alert.get('severity') == 'HIGH':
                    status = 'CRITICAL'
                    break
                elif alert.get('severity') == 'MEDIUM':
                    status = 'WARNING'
        
        # Check metrics thresholds
        if metrics.get('accuracy', 1.0) < 0.85:
            status = 'CRITICAL'
        elif metrics.get('accuracy', 1.0) < 0.90:
            if status == 'HEALTHY':
                status = 'WARNING'
        
        if metrics.get('recall', 1.0) < 0.80:
            status = 'CRITICAL'
        
        return status
    
    def get_current_metrics(self) -> Dict:
        # Get current metrics snapshot
        if not self.dashboard_state['current_session']:
            return {}
        
        return self.dashboard_state['current_session']['metrics']
    
    def get_metrics_trend(self, metric_name: str, hours: int = 24) -> List[Dict]:
        # Get trend of specific metric over time
        trend = []
        
        for entry in self.dashboard_state['metrics_24h']:
            if metric_name in entry['metrics']:
                trend.append({
                    'timestamp': entry['timestamp'],
                    'value': entry['metrics'][metric_name]
                })
        
        return trend
    
    def get_system_health(self) -> Dict:
        # Get overall system health
        if not self.dashboard_state['metrics_24h']:
            return {'status': 'NO_DATA', 'message': 'No metrics available'}
        
        recent_metrics = self.dashboard_state['metrics_24h'][-10:]
        
        avg_accuracy = sum(m['metrics'].get('accuracy', 0) for m in recent_metrics) / len(recent_metrics)
        avg_precision = sum(m['metrics'].get('precision', 0) for m in recent_metrics) / len(recent_metrics)
        avg_recall = sum(m['metrics'].get('recall', 0) for m in recent_metrics) / len(recent_metrics)
        
        health = {
            'status': self.dashboard_state['system_status'],
            'last_updated': self.dashboard_state['last_updated'],
            'recent_avg_accuracy': float(avg_accuracy),
            'recent_avg_precision': float(avg_precision),
            'recent_avg_recall': float(avg_recall),
            'active_alerts': len(self.dashboard_state['alerts']),
            'total_predictions': sum(m['metrics'].get('predictions_count', 0) for m in recent_metrics)
        }
        
        return health
    
    def get_alerts_summary(self) -> Dict:
        # Get summary of recent alerts
        alerts_by_type = {}
        
        for alert in self.dashboard_state['alerts']:
            alert_type = alert.get('type', 'UNKNOWN')
            if alert_type not in alerts_by_type:
                alerts_by_type[alert_type] = {'count': 0, 'severity': 'LOW'}
            
            alerts_by_type[alert_type]['count'] += 1
            
            if alert.get('severity') == 'HIGH':
                alerts_by_type[alert_type]['severity'] = 'HIGH'
            elif alert.get('severity') == 'MEDIUM' and alerts_by_type[alert_type]['severity'] != 'HIGH':
                alerts_by_type[alert_type]['severity'] = 'MEDIUM'
        
        return {
            'total_alerts': len(self.dashboard_state['alerts']),
            'alerts_by_type': alerts_by_type,
            'recent_alerts': self.dashboard_state['alerts'][-5:]
        }
    
    def render_console_dashboard(self) -> str:
        # Render dashboard as console output
        health = self.get_system_health()
        alerts = self.get_alerts_summary()
        
        dashboard = []
        dashboard.append("\n" + "=" * 100)
        dashboard.append("REAL-TIME PHISHING DETECTOR DASHBOARD")
        dashboard.append("=" * 100)
        
        dashboard.append(f"\nLast Updated: {health['last_updated']}")
        
        # Status indicator
        status = health['status']
        status_symbol = "[OK]" if status == "HEALTHY" else "[!]" if status == "WARNING" else "[X]"
        dashboard.append(f"\nSystem Status: {status_symbol} {status}")
        
        # Key metrics
        dashboard.append(f"\nKey Metrics (Recent Average):")
        dashboard.append(f"  Accuracy:  {health['recent_avg_accuracy']*100:6.2f}%")
        dashboard.append(f"  Precision: {health['recent_avg_precision']*100:6.2f}%")
        dashboard.append(f"  Recall:    {health['recent_avg_recall']*100:6.2f}%")
        
        # Activity
        dashboard.append(f"\nActivity:")
        dashboard.append(f"  Total Predictions (recent): {health['total_predictions']:,}")
        dashboard.append(f"  Active Alerts: {health['active_alerts']}")
        
        # Alerts
        if alerts['total_alerts'] > 0:
            dashboard.append(f"\nAlerts ({alerts['total_alerts']} total):")
            for alert_type, data in alerts['alerts_by_type'].items():
                severity_symbol = "[!!!]" if data['severity'] == "HIGH" else "[!!]" if data['severity'] == "MEDIUM" else "[!]"
                dashboard.append(f"  {severity_symbol} {alert_type}: {data['count']} occurrences ({data['severity']})")
            
            dashboard.append(f"\nRecent Alerts:")
            for i, alert in enumerate(alerts['recent_alerts'][:3], 1):
                if isinstance(alert, dict) and 'message' in alert:
                    dashboard.append(f"  {i}. {alert.get('message', str(alert))[:70]}")
        else:
            dashboard.append(f"\nAlerts: NONE")
        
        dashboard.append("\n" + "=" * 100)
        
        return "\n".join(dashboard)
    
    def get_performance_report(self) -> str:
        # Generate performance report
        if not self.dashboard_state['metrics_24h']:
            return "No data available"
        
        report = []
        report.append("=" * 80)
        report.append("24-HOUR PERFORMANCE REPORT")
        report.append("=" * 80)
        
        metrics_list = self.dashboard_state['metrics_24h']
        
        report.append(f"\nSamples Analyzed: {len(metrics_list)}")
        
        if metrics_list:
            # Get latest metrics
            latest = metrics_list[-1]['metrics']
            report.append(f"\nLatest Metrics:")
            report.append(f"  Accuracy:  {latest.get('accuracy', 0)*100:.2f}%")
            report.append(f"  Precision: {latest.get('precision', 0)*100:.2f}%")
            report.append(f"  Recall:    {latest.get('recall', 0)*100:.2f}%")
            report.append(f"  F1-Score:  {latest.get('f1_score', 0):.4f}")
            
            # Averages
            avg_acc = sum(m['metrics'].get('accuracy', 0) for m in metrics_list) / len(metrics_list)
            avg_prec = sum(m['metrics'].get('precision', 0) for m in metrics_list) / len(metrics_list)
            avg_rec = sum(m['metrics'].get('recall', 0) for m in metrics_list) / len(metrics_list)
            
            report.append(f"\n24-Hour Averages:")
            report.append(f"  Accuracy:  {avg_acc*100:.2f}%")
            report.append(f"  Precision: {avg_prec*100:.2f}%")
            report.append(f"  Recall:    {avg_rec*100:.2f}%")
        
        report.append("\n" + "=" * 80)
        
        return "\n".join(report)
    
    def save_dashboard_state(self, filepath: str = None):
        # Save dashboard state to file
        if filepath is None:
            filepath = os.path.join(self.metrics_dir, "dashboard_state.json")
        
        with open(filepath, 'w') as f:
            json.dump(self.dashboard_state, f, indent=2, default=str)
        
        print(f"[DASHBOARD] Dashboard state saved to {filepath}")
        return filepath
    
    def load_dashboard_state(self, filepath: str = "monitoring/logs/dashboard_state.json"):
        # Load dashboard state from file
        if os.path.exists(filepath):
            with open(filepath, 'r') as f:
                self.dashboard_state = json.load(f)
        
        return self.dashboard_state


def create_dashboard(metrics_dir: str = "monitoring/logs") -> RealtimeDashboard:
    # Factory function to create dashboard
    return RealtimeDashboard(metrics_dir)
