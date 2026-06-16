# model_understanding/feature_importance.py
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from .utils import save_figure, normalize_scores

class FeatureImportanceAnalyzer:
    # Extract and rank feature importance
    
    def __init__(self, detector):
        self.detector = detector
    
    def extract_features_from_email(self, subject, body, from_addr, to_addr):
        # Extract key features from email
        features = {}
        
        # Linguistic features
        features['subject_length'] = len(subject)
        features['body_length'] = len(body)
        features['num_urls'] = body.count('http://') + body.count('https://')
        features['num_exclamations'] = body.count('!') + subject.count('!')
        features['num_questions'] = body.count('?') + subject.count('?')
        features['caps_ratio'] = sum(1 for c in body if c.isupper()) / max(len(body), 1)
        
        # Urgency indicators
        urgency_words = ['urgent', 'immediate', 'now', 'asap', 'act', 'required', 'action']
        features['urgency_score'] = sum(body.lower().count(w) + subject.lower().count(w) 
                                        for w in urgency_words)
        
        # Verification indicators
        verify_words = ['verify', 'confirm', 'validate', 'authenticate', 'update account']
        features['verification_score'] = sum(body.lower().count(w) + subject.lower().count(w) 
                                            for w in verify_words)
        
        # Credential indicators
        credential_words = ['password', 'pin', 'credit card', 'ssn', 'bank']
        features['credential_score'] = sum(body.lower().count(w) + subject.lower().count(w) 
                                          for w in credential_words)
        
        # Domain analysis
        features['suspicious_domain'] = 1 if any(x in from_addr.lower() for x in ['noreply', 'no-reply', 'notification']) else 0
        
        # Hard indicators
        features['has_html_form'] = 1 if '<form' in body else 0
        features['has_embedded_content'] = 1 if '<iframe' in body or '<script' in body else 0
        
        return features
    
    def calculate_feature_importance(self, emails_data):
        # Calculate importance score for each feature
        print("[FEATURE] Calculating feature importance...")
        
        all_features = {}
        phishing_features = {}
        legitimate_features = {}
        
        for email_data in emails_data:
            features = email_data['features']
            is_phishing = email_data['is_phishing']
            
            for feature_name, value in features.items():
                if feature_name not in all_features:
                    all_features[feature_name] = []
                    phishing_features[feature_name] = []
                    legitimate_features[feature_name] = []
                
                all_features[feature_name].append(value)
                if is_phishing:
                    phishing_features[feature_name].append(value)
                else:
                    legitimate_features[feature_name].append(value)
        
        # Calculate importance as correlation with phishing
        importance_scores = {}
        for feature_name in all_features:
            phishing_mean = np.mean(phishing_features[feature_name]) if phishing_features[feature_name] else 0
            legitimate_mean = np.mean(legitimate_features[feature_name]) if legitimate_features[feature_name] else 0
            
            importance = abs(phishing_mean - legitimate_mean)
            importance_scores[feature_name] = importance
        
        return importance_scores
    
    def plot_feature_importance_bar(self, importance_scores):
        # Bar chart of feature importance
        print("[FEATURE] Plotting feature importance...")
        
        features = list(importance_scores.keys())
        scores = list(importance_scores.values())
        
        sorted_idx = np.argsort(scores)[::-1]
        sorted_features = [features[i] for i in sorted_idx]
        sorted_scores = [scores[i] for i in sorted_idx]
        
        fig, ax = plt.subplots(figsize=(12, 6))
        
        colors = plt.cm.RdYlGn_r(np.linspace(0.2, 0.8, len(sorted_features)))
        ax.barh(range(len(sorted_features)), sorted_scores, color=colors)
        ax.set_yticks(range(len(sorted_features)))
        ax.set_yticklabels(sorted_features)
        ax.set_xlabel('Importance Score')
        ax.set_title('Feature Importance for Phishing Detection', fontweight='bold', fontsize=12)
        
        # Add value labels
        for i, v in enumerate(sorted_scores):
            ax.text(v + 0.01, i, f'{v:.3f}', va='center')
        
        plt.tight_layout()
        return fig
    
    def plot_feature_distribution(self, emails_data, top_n=6):
        # Distribution plots for top features
        print("[FEATURE] Plotting feature distributions...")
        
        # Calculate importance first
        importance_scores = self.calculate_feature_importance(emails_data)
        top_features = sorted(importance_scores.items(), key=lambda x: x[1], reverse=True)[:top_n]
        top_feature_names = [f[0] for f in top_features]
        
        fig, axes = plt.subplots(2, 3, figsize=(15, 8))
        axes = axes.flatten()
        
        for idx, feature_name in enumerate(top_feature_names):
            phishing_values = []
            legitimate_values = []
            
            for email_data in emails_data:
                if feature_name in email_data['features']:
                    if email_data['is_phishing']:
                        phishing_values.append(email_data['features'][feature_name])
                    else:
                        legitimate_values.append(email_data['features'][feature_name])
            
            ax = axes[idx]
            
            if phishing_values and legitimate_values:
                ax.hist(phishing_values, bins=15, alpha=0.6, label='Phishing', color='red')
                ax.hist(legitimate_values, bins=15, alpha=0.6, label='Legitimate', color='green')
            
            ax.set_title(feature_name, fontweight='bold')
            ax.set_xlabel('Value')
            ax.set_ylabel('Frequency')
            ax.legend()
            ax.grid(True, alpha=0.3)
        
        plt.tight_layout()
        return fig
    
    def generate_feature_report(self, importance_scores):
        # Generate detailed feature report
        print("[FEATURE] Generating report...")
        
        sorted_features = sorted(importance_scores.items(), key=lambda x: x[1], reverse=True)
        
        report = []
        report.append("=== Feature Importance Report ===\n")
        report.append(f"Total Features Analyzed: {len(importance_scores)}\n\n")
        
        report.append("Top 10 Most Important Features:\n")
        for rank, (feature_name, score) in enumerate(sorted_features[:10], 1):
            report.append(f"{rank}. {feature_name}: {score:.3f}\n")
        
        report.append("\nBottom 5 Least Important Features:\n")
        for rank, (feature_name, score) in enumerate(sorted_features[-5:], 1):
            report.append(f"{rank}. {feature_name}: {score:.3f}\n")
        
        return "".join(report)


def analyze_feature_importance(detector, emails_list):
    # Quick feature importance analysis
    analyzer = FeatureImportanceAnalyzer(detector)
    
    # Prepare data
    emails_data = []
    for email in emails_list:
        features = analyzer.extract_features_from_email(
            subject=email['subject'],
            body=email['body'],
            from_addr=email.get('from', ''),
            to_addr=email.get('to', '')
        )
        
        result = detector.predict(
            subject=email['subject'],
            from_addr=email.get('from', ''),
            to_addr=email.get('to', ''),
            reply_to=email.get('reply_to', ''),
            body=email['body'],
            date=email.get('date', '')
        )
        
        emails_data.append({
            'features': features,
            'is_phishing': result['is_phishing']
        })
    
    # Calculate importance
    importance_scores = analyzer.calculate_feature_importance(emails_data)
    
    # Generate visualizations
    fig1 = analyzer.plot_feature_importance_bar(importance_scores)
    save_figure("feature_importance_bar.png", fig1)
    
    fig2 = analyzer.plot_feature_distribution(emails_data)
    save_figure("feature_distribution.png", fig2)
    
    report = analyzer.generate_feature_report(importance_scores)
    print(report)
    
    return importance_scores, report, fig1, fig2
