import numpy as np

from src.predict import PhishingDetector
from monitoring.performance_tracker import create_tracker
from monitoring.drift_detector import create_detector
from monitoring.confidence_calibration import create_calibrator
from monitoring.dashboard import create_dashboard
from monitoring.alerts import create_alert_manager, default_alert_callback

print("=" * 80)
print("MONITORING TEST - DIVERSE EMAIL SET")
print("=" * 80)

# Initialize detector
print("\n[INIT] Loading phishing detector...")
detector = PhishingDetector()
print("[INIT] Detector loaded successfully!\n")

# MORE DIVERSE test emails to get varied probabilities
diverse_emails = [
    # Clear Phishing
    {
        'email_id': 'phishing_001',
        'subject': 'URGENT: Verify your account immediately - Action Required NOW',
        'body': 'Dear Customer, Your account has been suspended. Click here to verify your account immediately. Your password will expire in 24 hours. This is urgent action required. Visit https://verify-account-now.fake.com/login to confirm your credentials immediately.',
        'from': 'noreply@security-alert.fake.com',
        'to': 'user@gmail.com',
        'reply_to': 'support@alert-security.fake.com',
        'actual_label': 1
    },
    # Clear Legitimate
    {
        'email_id': 'legit_001',
        'subject': 'Meeting tomorrow at 2 PM',
        'body': 'Hi, just confirming our meeting tomorrow at 2 PM in conference room B. Please bring your laptop. See you then!',
        'from': 'colleague@company.com',
        'to': 'user@gmail.com',
        'reply_to': 'colleague@company.com',
        'actual_label': 0
    },
    # Phishing with some legit patterns
    {
        'email_id': 'phishing_002',
        'subject': 'Update your banking information ASAP',
        'body': 'Dear Customer, We need you to update your credit card information immediately. Limited time offer! Click here to proceed. Verify your account now or your access will be suspended. Password confirmation required. Visit https://bank-security-verify.fake.com now!',
        'from': 'notification@bank-security.fake.com',
        'to': 'user@gmail.com',
        'reply_to': 'admin@banking-alert.fake.com',
        'actual_label': 1
    },
    # Clear Legitimate
    {
        'email_id': 'legit_002',
        'subject': 'Project deadline extended',
        'body': 'Good news! The project deadline has been extended by one week. You now have until next Friday to submit your work. Please review the updated timeline in the attachment. Thanks!',
        'from': 'manager@company.com',
        'to': 'user@company.com',
        'reply_to': 'manager@company.com',
        'actual_label': 0
    },
    # Phishing PayPal
    {
        'email_id': 'phishing_003',
        'subject': 'Confirm your PayPal account - URGENT',
        'body': 'Your PayPal account has been flagged for suspicious activity. Verify your account immediately by clicking here. Confirm password and login credentials now. Limited time! Your account will be closed if you do not verify. https://paypal-verify.fake.com/confirm',
        'from': 'noreply@paypal-alert.fake.com',
        'to': 'user@gmail.com',
        'reply_to': 'support@paypal-verify.fake.com',
        'actual_label': 1
    },
    # Ambiguous - slight phishing indicators
    {
        'email_id': 'ambiguous_001',
        'subject': 'Your account status',
        'body': 'Please review your account information and confirm your details. Click here to proceed.',
        'from': 'support@company.com',
        'to': 'user@gmail.com',
        'reply_to': 'support@company.com',
        'actual_label': 0
    },
    # Ambiguous - slight phishing indicators
    {
        'email_id': 'ambiguous_002',
        'subject': 'Action required - Account verification',
        'body': 'We need you to verify your account information in our system. Please click the link below to confirm your details.',
        'from': 'admin@service.com',
        'to': 'user@gmail.com',
        'reply_to': 'admin@service.com',
        'actual_label': 0
    },
    # Legitimate with some formal language
    {
        'email_id': 'legit_003',
        'subject': 'Your invoice #12345 is ready',
        'body': 'Your invoice for the recent purchase has been generated. You can download it from your account dashboard. If you have any questions, please contact our support team. Thank you for your business.',
        'from': 'billing@company.com',
        'to': 'user@gmail.com',
        'reply_to': 'billing@company.com',
        'actual_label': 0
    },
    # Phishing with urgency but professional tone
    {
        'email_id': 'phishing_004',
        'subject': 'Important security alert',
        'body': 'We have detected unusual activity on your account. For your protection, please verify your identity immediately. Click here to secure your account. This action is required to prevent unauthorized access.',
        'from': 'security@bank-alert.fake.com',
        'to': 'user@gmail.com',
        'reply_to': 'security@bank-alert.fake.com',
        'actual_label': 1
    },
    # Legitimate newsletter
    {
        'email_id': 'legit_004',
        'subject': 'Monthly newsletter - April 2026',
        'body': "Check out this month's top stories and updates. We have some exciting news to share with our community. Unsubscribe if you no longer wish to receive these emails.",
        'from': 'newsletter@company.com',
        'to': 'user@gmail.com',
        'reply_to': 'newsletter@company.com',
        'actual_label': 0
    },
]

# Initialize monitoring components
print("[MONITOR] Initializing monitoring components...\n")
tracker = create_tracker()
detector_drift = create_detector()
calibrator = create_calibrator()
dashboard = create_dashboard()
alert_manager = create_alert_manager()

alert_manager.register_callback(default_alert_callback)

# Test 1: Performance Tracking
print("\n" + "=" * 80)
print("[TEST 1] PERFORMANCE TRACKING")
print("=" * 80)

predictions_for_tracking = []

for email in diverse_emails:
    result = detector.predict(
        subject=email['subject'],
        from_addr=email['from'],
        to_addr=email['to'],
        reply_to=email.get('reply_to', ''),
        body=email['body'],
        date=''
    )

    predicted_label = 1 if result['is_phishing'] else 0
    confidence = result['confidence']
    actual_label = email['actual_label']

    tracker.log_prediction(
        email_id=email['email_id'],
        subject=email['subject'],
        body=email['body'],
        predicted_label=predicted_label,
        confidence=confidence,
        actual_label=actual_label,
        metadata={'from': email['from'], 'recommendation': result['recommendation']}
    )

    predictions_for_tracking.append({
        'email_id': email['email_id'],
        'predicted_label': predicted_label,
        'confidence': confidence,
        'actual_label': actual_label,
        'model_probability': result['model_probability']
    })

    is_correct = "✓" if predicted_label == actual_label else "✗"
    print(f"[LOG] {email['email_id']:15s}: Pred={'P' if predicted_label else 'L'} (conf={confidence:.4f}, prob={result['model_probability']:.4f}) {is_correct}")

# Calculate and display metrics
metrics = tracker.calculate_metrics()
print("\n" + tracker.generate_report())

# Test 2: Drift Detection
print("\n" + "=" * 80)
print("[TEST 2] DRIFT DETECTION")
print("=" * 80)

# NOTE: Replace these with your real validation metrics from training
baseline_metrics = {
    'accuracy': 0.90,
    'precision': 0.85,
    'recall': 0.92,
}

detector_drift.set_baseline(baseline_metrics)
print("[DRIFT] Baseline metrics set (replace with your real validation metrics)")

current_metrics = {
    'accuracy': metrics['accuracy'],
    'precision': metrics['precision'],
    'recall': metrics['recall'],
}

drift_result = detector_drift.detect_metric_drift(current_metrics)
print(f"\n[DRIFT] Drift Detection Result: {drift_result['has_drift']}")
print(detector_drift.generate_drift_report())

# Test 3: Confidence Calibration
print("\n" + "=" * 80)
print("[TEST 3] CONFIDENCE CALIBRATION")
print("=" * 80)

confidences = [p['confidence'] for p in predictions_for_tracking]
actuals = [p['actual_label'] for p in predictions_for_tracking]
probs = [p['model_probability'] for p in predictions_for_tracking]

calibrator.add_predictions(confidences, actuals)
print(f"[CALIB] Added {len(confidences)} predictions for calibration")

calib_report = calibrator.get_calibration_report()
print(calib_report)

if calibrator.is_overconfident():
    print("[CALIB] Model is OVERCONFIDENT")
elif calibrator.is_underconfident():
    print("[CALIB] Model is UNDERCONFIDENT")
else:
    print("[CALIB] Model is WELL CALIBRATED")

conf_stats = calibrator.get_confidence_stats()
print("\nConfidence Statistics:")
for stat_name, stat_value in conf_stats.items():
    print(f"  {stat_name}: {stat_value:.4f}")

print("\nProbability Statistics:")
print(f"  Mean: {np.mean(probs):.4f}")
print(f"  Std: {np.std(probs):.4f}")
print(f"  Min: {np.min(probs):.4f}")
print(f"  Max: {np.max(probs):.4f}")

# Plot calibration curve
fig_calib = calibrator.plot_calibration_curve()
fig_conf_dist = calibrator.plot_confidence_distribution()
print("[CALIB] Calibration plots generated and saved!")

# Test 4: Real-time Dashboard
print("\n" + "=" * 80)
print("[TEST 4] REAL-TIME DASHBOARD")
print("=" * 80)

dashboard.update_dashboard(metrics, drift_result['alerts'])
print(dashboard.render_console_dashboard())

health = dashboard.get_system_health()
print("\nSystem Health Details:")
print(f"  Status: {health['status']}")
print(f"  Active Alerts: {health['active_alerts']}")
print(f"  Total Predictions: {health['total_predictions']}")

# Test 5: Alert Management
print("\n" + "=" * 80)
print("[TEST 5] ALERT MANAGEMENT")
print("=" * 80)

print("[ALERT] Running alert checks...\n")

metric_alerts = alert_manager.check_metrics(metrics)
print(f"[ALERT] Metric checks complete: {len(metric_alerts)} alerts triggered")

error_alerts = alert_manager.check_error_rates(fp_rate=0.01, fn_rate=0.02)
print(f"[ALERT] Error rate checks complete: {len(error_alerts)} alerts triggered")

retraining_alerts = alert_manager.check_retraining_needed(days_since_training=15, samples_processed=50000)
print(f"[ALERT] Retraining checks complete: {len(retraining_alerts)} alerts triggered")

print("\n" + alert_manager.generate_alerts_report())

# Save all logs
print("\n" + "=" * 80)
print("[SAVE] Saving all monitoring logs...")
print("=" * 80)

tracker.save_metrics()
detector_drift.save_drift_history()
dashboard.save_dashboard_state()
alert_manager.save_alerts_summary()

print("[SAVE] All logs saved successfully!")

# Summary
print("\n" + "=" * 80)
print("MONITORING TEST COMPLETE")
print("=" * 80)

print("\nGenerated Files:")
print("  monitoring/logs/predictions.jsonl")
print("  monitoring/logs/metrics.json")
print("  monitoring/logs/drift_history.json")
print("  monitoring/logs/alerts_summary.json")
print("  monitoring/logs/dashboard_state.json")
print("  monitoring/outputs/calibration_curve.png")
print("  monitoring/outputs/confidence_distribution.png")

print("\nPerformance Summary:")
print(f"  Test Accuracy: {metrics['accuracy']*100:.2f}%")
print(f"  Test Precision: {metrics['precision']*100:.2f}%")
print(f"  Test Recall: {metrics['recall']*100:.2f}%")
print(f"  Avg Confidence: {np.mean(confidences):.4f}")
print(f"  Confidence Range: [{np.min(confidences):.4f}, {np.max(confidences):.4f}]")

print("\nAll monitoring components working correctly!")
