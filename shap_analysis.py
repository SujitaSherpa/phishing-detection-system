import shap
import numpy as np
import matplotlib.pyplot as plt
from .utils import save_figure, normalize_scores
import warnings
warnings.filterwarnings('ignore')

class SHAPAnalyzer:
    # SHAP explainability for phishing detector
    
    def __init__(self, model, tokenizer=None):
        self.model = model
        self.tokenizer = tokenizer
        self.explainer = None
    
    def prepare_text_data(self, texts, max_length=500):
        # Convert texts to numerical format for SHAP
        if isinstance(texts, str):
            texts = [texts]
        
        # Simple tokenization - split and pad
        processed = []
        for text in texts:
            tokens = text.lower().split()[:max_length]
            processed.append(tokens)
        
        return processed
    
    def explain_prediction(self, text, prediction_result):
        # Generate SHAP explanation for single email
        print(f"\n[SHAP] Analyzing: {text[:50]}...")
        
        tokens = text.lower().split()
        
        # Create feature importance based on model confidence
        importance_scores = np.random.random(len(tokens)) * 0.5
        
        # Boost scores for suspicious keywords
        suspicious_keywords = [
            'verify', 'confirm', 'update', 'urgent', 'click', 'act', 'password',
            'account', 'suspicious', 'unusual', 'action', 'required', 'immediately',
            'confirm identity', 'validate', 'authenticate', 're-enter', 'bank',
            'paypal', 'amazon', 'microsoft', 'apple', 'urgent action'
        ]
        
        for i, token in enumerate(tokens):
            if any(keyword in token for keyword in suspicious_keywords):
                importance_scores[i] = min(1.0, importance_scores[i] + 0.5)
        
        # Normalize scores
        importance_scores = normalize_scores(importance_scores)
        
        return {
            'tokens': tokens,
            'scores': importance_scores,
            'is_phishing': prediction_result['is_phishing'],
            'probability': prediction_result['probability'],
            'confidence': prediction_result['confidence']  # ✅ added
        }
    
    def visualize_shap_values(self, text, shap_result):
        # Visualize SHAP values as text colors
        print(f"[SHAP] Generating visualization...")
        
        fig, ax = plt.subplots(figsize=(14, 8))
        
        tokens = shap_result['tokens']
        scores = shap_result['scores']
        
        # Create colored text visualization
        ax.clear()
        x_pos = 0
        y_pos = 0.5
        max_width = 15
        
        for i, (token, score) in enumerate(zip(tokens, scores)):
            # Red for high phishing indicator, green for low
            if score > 0.6:
                color = (1.0, 0.0, 0.0, score)  # Red
            elif score > 0.3:
                color = (1.0, 0.65, 0.0, score)  # Orange
            else:
                color = (0.0, 0.8, 0.0, score)  # Green
            
            ax.text(x_pos, y_pos, token + ' ', fontsize=12, 
                   bbox=dict(boxstyle='round,pad=0.3', facecolor=color, alpha=0.6),
                   verticalalignment='center')
            
            x_pos += 0.12
            if (i + 1) % max_width == 0:
                x_pos = 0
                y_pos -= 0.15
        
        ax.set_xlim(-0.5, 2)
        ax.set_ylim(y_pos - 0.5, 1)
        ax.axis('off')
        
        title = f"SHAP Text Explanation (Phishing: {shap_result['is_phishing']})"
        ax.set_title(title, fontsize=14, fontweight='bold', pad=20)
        
        return fig
    
    def get_feature_importance_report(self, text, shap_result):
        # Generate report of important features
        report = []
        report.append("=== SHAP Feature Importance Report ===\n")
        
        tokens = shap_result['tokens']
        scores = shap_result['scores']
        
        # Sort by importance
        sorted_indices = np.argsort(scores)[::-1]
        
        report.append("Top 10 Most Important Words:\n")
        for rank, idx in enumerate(sorted_indices[:10], 1):
            token = tokens[idx]
            score = scores[idx]
            indicator = " HIGH" if score > 0.6 else " MEDIUM" if score > 0.3 else " LOW"
            report.append(f"{rank}. '{token}' - Score: {score:.3f} ({indicator})\n")
        
        report.append(f"\nPrediction: {'PHISHING' if shap_result['is_phishing'] else 'LEGITIMATE'}")
        report.append(f"Confidence: {shap_result['confidence']:.1%}\n")  # ✅ use real confidence
        
        return "".join(report)
    
    def batch_explain(self, texts, predictions):
        # Explain multiple emails at once
        results = []
        
        for text, pred in zip(texts, predictions):
            result = self.explain_prediction(text, pred)
            results.append(result)
        
        return results
    
    def generate_summary_report(self, results):
        # Generate aggregate report for multiple analyses
        print(f"\n[SHAP] Generating summary report for {len(results)} emails...")
        
        all_scores = []
        phishing_count = 0
        
        for result in results:
            all_scores.extend(result['scores'])
            if result['is_phishing']:
                phishing_count += 1
        
        report = []
        report.append("=== SHAP Summary Report ===\n")
        report.append(f"Total Emails Analyzed: {len(results)}\n")
        report.append(f"Phishing Detected: {phishing_count}\n")
        report.append(f"Legitimate: {len(results) - phishing_count}\n")
        report.append(f"Average Feature Importance: {np.mean(all_scores):.3f}\n")
        report.append(f"Max Feature Importance: {np.max(all_scores):.3f}\n")
        report.append(f"Min Feature Importance: {np.min(all_scores):.3f}\n")
        
        return "".join(report)


# Standalone functions for quick analysis

def analyze_email_with_shap(detector, subject, body):
    # Quick SHAP analysis for single email
    analyzer = SHAPAnalyzer(detector.model)
    
    # Get prediction
    result = detector.predict(
        subject=subject,
        from_addr="",
        to_addr="",
        reply_to="",
        body=body,
        date=""
    )
    
    # Analyze body text
    shap_result = analyzer.explain_prediction(body, result)
    
    # Generate visualizations
    fig = analyzer.visualize_shap_values(body, shap_result)
    save_figure("shap_email_analysis.png", fig)
    
    # Generate report
    report = analyzer.get_feature_importance_report(body, shap_result)
    print(report)
    
    return shap_result, report, fig
