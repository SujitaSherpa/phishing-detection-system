# monitoring/confidence_calibration.py
import numpy as np
import matplotlib.pyplot as plt
from typing import List, Tuple, Dict
from pathlib import Path

class ConfidenceCalibration:
    # Analyze model confidence calibration
    
    def __init__(self, output_dir: str = "monitoring/outputs"):
        self.output_dir = output_dir
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        
        self.predictions = []
        self.calibration_curve = None
    
    def add_predictions(self, confidences: List[float], actuals: List[int]):
        # Add predictions for calibration analysis
        if len(confidences) != len(actuals):
            raise ValueError("Confidences and actuals must have same length")
        
        for conf, actual in zip(confidences, actuals):
            self.predictions.append({
                'confidence': conf,
                'actual': actual
            })
    
    def calculate_calibration_curve(self, n_bins: int = 10) -> Dict:
        # Calculate calibration curve (expected vs actual accuracy)
        if not self.predictions:
            return {'error': 'No predictions available'}
        
        confidences = np.array([p['confidence'] for p in self.predictions])
        actuals = np.array([p['actual'] for p in self.predictions])
        
        # Bin predictions by confidence
        bin_edges = np.linspace(0, 1, n_bins + 1)
        bin_indices = np.digitize(confidences, bin_edges) - 1
        
        calibration_data = []
        
        for bin_idx in range(n_bins):
            mask = bin_indices == bin_idx
            
            if not np.any(mask):
                continue
            
            bin_confidences = confidences[mask]
            bin_actuals = actuals[mask]
            
            mean_confidence = np.mean(bin_confidences)
            accuracy = np.mean(bin_actuals)
            count = np.sum(mask)
            
            calibration_data.append({
                'bin': bin_idx,
                'mean_confidence': float(mean_confidence),
                'accuracy': float(accuracy),
                'count': int(count),
                'calibration_error': float(abs(mean_confidence - accuracy))
            })
        
        self.calibration_curve = calibration_data
        return calibration_data
    
    def calculate_ece(self) -> float:
        # Expected Calibration Error
        if not self.calibration_curve:
            self.calculate_calibration_curve()
        
        if not self.calibration_curve:
            return None
        
        total_samples = sum(b['count'] for b in self.calibration_curve)
        weighted_error = sum(
            b['calibration_error'] * b['count'] / total_samples 
            for b in self.calibration_curve
        )
        
        return float(weighted_error)
    
    def calculate_mce(self) -> float:
        # Maximum Calibration Error
        if not self.calibration_curve:
            self.calculate_calibration_curve()
        
        if not self.calibration_curve:
            return None
        
        return float(max(b['calibration_error'] for b in self.calibration_curve))
    
    def plot_calibration_curve(self, title: str = "Model Calibration Curve"):
        # Plot calibration curve
        if not self.calibration_curve:
            self.calculate_calibration_curve()
        
        fig, ax = plt.subplots(figsize=(10, 8))
        
        confidences = [b['mean_confidence'] for b in self.calibration_curve]
        accuracies = [b['accuracy'] for b in self.calibration_curve]
        counts = [b['count'] for b in self.calibration_curve]
        
        # Plot perfect calibration line
        ax.plot([0, 1], [0, 1], 'k--', label='Perfect Calibration', linewidth=2)
        
        # Plot model calibration
        sizes = [c * 10 for c in counts]
        scatter = ax.scatter(confidences, accuracies, s=sizes, alpha=0.6, 
                            c=range(len(confidences)), cmap='viridis', edgecolors='black')
        
        ax.set_xlabel('Mean Confidence', fontsize=12)
        ax.set_ylabel('Accuracy', fontsize=12)
        ax.set_title(title, fontsize=14, fontweight='bold')
        ax.set_xlim(0, 1)
        ax.set_ylim(0, 1)
        ax.grid(True, alpha=0.3)
        ax.legend()
        
        cbar = plt.colorbar(scatter, ax=ax)
        cbar.set_label('Bin Index')
        
        # Add ECE and MCE to plot
        ece = self.calculate_ece()
        mce = self.calculate_mce()
        
        textstr = f'ECE: {ece:.4f}\nMCE: {mce:.4f}'
        ax.text(0.05, 0.95, textstr, transform=ax.transAxes, 
               fontsize=11, verticalalignment='top',
               bbox=dict(boxstyle='round', facecolor='wheat', alpha=0.5))
        
        plt.tight_layout()
        plt.savefig(f"{self.output_dir}/calibration_curve.png", dpi=300, bbox_inches='tight')
        print(f"[CALIB] Calibration curve saved to {self.output_dir}/calibration_curve.png")
        return fig
    
    def plot_confidence_distribution(self):
        # Plot confidence distribution by actual class
        if not self.predictions:
            return None
        
        confidences_phishing = [p['confidence'] for p in self.predictions if p['actual'] == 1]
        confidences_legit = [p['confidence'] for p in self.predictions if p['actual'] == 0]
        
        fig, ax = plt.subplots(figsize=(12, 6))
        
        ax.hist(confidences_legit, bins=30, alpha=0.6, label='Legitimate (Actual)', color='green')
        ax.hist(confidences_phishing, bins=30, alpha=0.6, label='Phishing (Actual)', color='red')
        
        ax.set_xlabel('Model Confidence', fontsize=12)
        ax.set_ylabel('Frequency', fontsize=12)
        ax.set_title('Confidence Distribution by Actual Class', fontsize=14, fontweight='bold')
        ax.legend()
        ax.grid(True, alpha=0.3)
        
        plt.tight_layout()
        plt.savefig(f"{self.output_dir}/confidence_distribution.png", dpi=300, bbox_inches='tight')
        print(f"[CALIB] Confidence distribution saved to {self.output_dir}/confidence_distribution.png")
        return fig
    
    def plot_reliability_diagram(self):
        # Reliability diagram (another name for calibration curve)
        return self.plot_calibration_curve(title="Reliability Diagram")
    
    def get_calibration_report(self) -> str:
        # Generate calibration report
        if not self.calibration_curve:
            self.calculate_calibration_curve()
        
        ece = self.calculate_ece()
        mce = self.calculate_mce()
        
        report = []
        report.append("=" * 80)
        report.append("CONFIDENCE CALIBRATION REPORT")
        report.append("=" * 80)
        
        report.append(f"\nTotal Predictions: {len(self.predictions)}")
        report.append(f"\nCalibration Metrics:")
        report.append(f"  Expected Calibration Error (ECE): {ece:.4f}")
        report.append(f"  Maximum Calibration Error (MCE): {mce:.4f}")
        
        report.append(f"\nInterpretation:")
        if ece < 0.05:
            report.append(f"  Well-calibrated model (ECE < 0.05)")
        elif ece < 0.1:
            report.append(f"  Reasonably calibrated model (ECE < 0.1)")
        else:
            report.append(f"  Poorly calibrated model (ECE >= 0.1)")
        
        report.append(f"\nCalibration by Confidence Bin:")
        for bin_data in self.calibration_curve:
            report.append(f"  Bin {bin_data['bin']}: Confidence={bin_data['mean_confidence']:.3f}, " +
                        f"Accuracy={bin_data['accuracy']:.3f}, Error={bin_data['calibration_error']:.3f}, " +
                        f"Samples={bin_data['count']}")
        
        report.append(f"\n" + "=" * 80)
        
        return "\n".join(report)
    
    def is_overconfident(self) -> bool:
        # Check if model is overconfident
        if not self.predictions:
            return None
        
        confidences = np.array([p['confidence'] for p in self.predictions])
        actuals = np.array([p['actual'] for p in self.predictions])
        
        mean_confidence = np.mean(confidences)
        accuracy = np.mean(actuals)
        
        return mean_confidence > accuracy
    
    def is_underconfident(self) -> bool:
        # Check if model is underconfident
        if not self.predictions:
            return None
        
        confidences = np.array([p['confidence'] for p in self.predictions])
        actuals = np.array([p['actual'] for p in self.predictions])
        
        mean_confidence = np.mean(confidences)
        accuracy = np.mean(actuals)
        
        return mean_confidence < accuracy
    
    def get_confidence_stats(self) -> Dict:
        # Get confidence statistics
        if not self.predictions:
            return {}
        
        confidences = np.array([p['confidence'] for p in self.predictions])
        
        return {
            'mean_confidence': float(np.mean(confidences)),
            'std_confidence': float(np.std(confidences)),
            'min_confidence': float(np.min(confidences)),
            'max_confidence': float(np.max(confidences)),
            'median_confidence': float(np.median(confidences)),
            'q25': float(np.percentile(confidences, 25)),
            'q75': float(np.percentile(confidences, 75))
        }


def create_calibrator() -> ConfidenceCalibration:
    # Factory function to create calibrator
    return ConfidenceCalibration()
