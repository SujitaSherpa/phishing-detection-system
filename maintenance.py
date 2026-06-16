from emails_db_handler import EmailDatabaseHandler

print("Database Maintenance Tool")
print("=" * 50)

db = EmailDatabaseHandler("emails.db")

while True:
    print("\nOptions:")
    print("1. View database size")
    print("2. Delete analyses older than 30 days")
    print("3. Delete analyses older than 7 days")
    print("4. Keep only phishing analyses")
    print("5. Run full cleanup routine")
    print("6. Exit")
    
    choice = input("Select option (1-6): ").strip()
    
    if choice == "1":
        size = db.get_database_size()
        print(f"Database size: {size['total_size_mb']} MB")
        print(f"Emails: {size['emails']}")
        print(f"Analyses: {size['analyses']}")
    
    elif choice == "2":
        deleted = db.delete_old_analyses(30)
        print(f"Deleted {deleted} analyses")
    
    elif choice == "3":
        deleted = db.delete_old_analyses(7)
        print(f"Deleted {deleted} analyses")
    
    elif choice == "4":
        deleted = db.delete_analyses_by_risk()
        print(f"Deleted {deleted} non-phishing analyses")
    
    elif choice == "5":
        result = db.cleanup_routine(days=30, keep_phishing_only=True)
        print(f"Cleanup completed: {result}")
    
    elif choice == "6":
        break
    
    else:
        print("Invalid option")

db.close()
print("Maintenance complete")
