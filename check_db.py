from emails_db_handler import EmailDatabaseHandler

print("=" * 60)
print("DATABASE CHECKER")
print("=" * 60)

db = EmailDatabaseHandler("emails.db")

print("\n1. DATABASE SIZE")
size = db.get_database_size()
print(f"   Total size: {size['total_size_mb']} MB")
print(f"   Emails: {size['emails']}")
print(f"   Analyses: {size['analyses']}")

print("\n2. ANALYSIS STATISTICS")
stats = db.get_analysis_stats()
print(f"   Total analyses: {stats['total']}")
print(f"   Phishing: {stats['phishing']}")
print(f"   Legitimate: {stats['legitimate']}")
print(f"   Phishing %: {stats['phishing_percentage']:.2f}%")

print("\n3. AVERAGE CONFIDENCE")
avg_conf = db.get_average_confidence()
print(f"   Average confidence: {avg_conf:.2f}%")

print("\n4. RECENT ANALYSES (Last 10)")
print("-" * 60)
analyses = db.get_all_analyses(limit=10)

if analyses:
    for idx, analysis in enumerate(analyses, 1):
        print(f"\n   [{idx}] Analysis ID: {analysis['id']}")
        print(f"       Email ID: {analysis['email_id']}")
        print(f"       From: {analysis['sender']}")
        print(f"       Subject: {analysis['subject']}")
        print(f"       Is Phishing: {bool(analysis['is_phishing'])}")
        print(f"       Confidence: {analysis['confidence']:.2f}%")
        print(f"       Probability: {analysis['probability']:.2f}%")
        print(f"       Timestamp: {analysis['analysis_timestamp']}")
else:
    print("   No analyses found")

print("\n" + "=" * 60)

db.close()
