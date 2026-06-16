# test_model_understanding.py
import sys
sys.path.append('.')

from src.predict import PhishingDetector
from model_understanding.shap_analysis import analyze_email_with_shap
from model_understanding.attention_visualization import visualize_email_attention
from model_understanding.feature_importance import analyze_feature_importance

# Initialize detector
print("[INIT] Loading phishing detector...")
detector = PhishingDetector()
print("[INIT] Detector loaded successfully!\n")

# Sample emails for testing
sample_emails = [
    {
        'subject': 'URGENT: Verify your account immediately',
        'body': 'Click here to verify your account. Your password will expire in 24 hours. Urgent action required!',
        'from': 'noreply@security-alert.com',
        'to': 'user@gmail.com'
    },
    {
        'subject': 'Meeting tomorrow at 2 PM',
        'body': 'Hi, just confirming our meeting tomorrow at 2 PM in conference room B. See you then!',
        'from': 'colleague@company.com',
        'to': 'user@gmail.com'
    },
    {
        'subject': 'Update your banking information',
        'body': 'Dear Customer, we need you to update your credit card information. Click here to proceed. Do this immediately!',
        'from': 'notification@bank-security.com',
        'to': 'user@gmail.com'
    },
    {
        'subject': 'Project deadline extended',
        'body': 'Good news! The project deadline has been extended by one week. You now have until next Friday to submit your work.',
        'from': 'manager@company.com',
        'to': 'user@gmail.com'
    }
]

print("=" * 80)
print("MODEL UNDERSTANDING EXPLAINABILITY ANALYSIS")
print("=" * 80)

# 1. SHAP ANALYSIS
print("\n\n[1] RUNNING SHAP ANALYSIS...")
print("*" * 80)

for i, email in enumerate(sample_emails[:2], 1):
    print(f"\n[EMAIL {i}] Subject: {email['subject']}")
    print(f"Body preview: {email['body'][:60]}...\n")
    
    try:
        shap_result, report, fig = analyze_email_with_shap(detector, email['subject'], email['body'])
        print(report)
        print(f"[SUCCESS] SHAP visualization saved!")
    except Exception as e:
        print(f"[ERROR] SHAP analysis failed: {e}")

# 2. ATTENTION VISUALIZATION
print("\n\n[2] RUNNING ATTENTION VISUALIZATION...")
print("*" * 80)

for i, email in enumerate(sample_emails[:2], 1):
    print(f"\n[EMAIL {i}] Subject: {email['subject']}\n")
    
    try:
        fig1, fig2, fig3, report = visualize_email_attention(detector, email['subject'], email['body'])
        print(report)
        print(f"[SUCCESS] Attention visualizations saved!")
    except Exception as e:
        print(f"[ERROR] Attention visualization failed: {e}")

# 3. FEATURE IMPORTANCE ANALYSIS
print("\n\n[3] RUNNING FEATURE IMPORTANCE ANALYSIS...")
print("*" * 80)

try:
    importance_scores, report, fig1, fig2 = analyze_feature_importance(detector, sample_emails)
    print(report)
    print(f"[SUCCESS] Feature importance visualizations saved!")
except Exception as e:
    print(f"[ERROR] Feature importance analysis failed: {e}")

# SUMMARY
print("\n\n" + "=" * 80)
print("ANALYSIS COMPLETE")
print("=" * 80)
print("\nGenerated Outputs:")
print("  SHAP Feature Importance Report")
print("  SHAP Text Explanation Visualization")
print("  Attention Heatmaps")
print("  Attention Top Tokens Bar Chart")
print("  Attention Timeline Graph")
print("  Feature Importance Bar Chart")
print("  Feature Distribution Histograms")
print("\nAll visualizations saved to: model_understanding/outputs/")
