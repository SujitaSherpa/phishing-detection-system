from emails_db_handler import EmailDatabaseHandler

print("Testing Email Database Handler...")

db = EmailDatabaseHandler("emails.db")
print("Connection successful")

total = db.get_email_count()
print(f"Total emails: {total}")

stats = db.get_analysis_stats()
print(f"Analysis stats: {stats}")

db.close()
print("Test completed!")
