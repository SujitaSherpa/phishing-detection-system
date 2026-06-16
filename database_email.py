from datetime import datetime, timedelta
import sqlite3

# Database file name
DB_FILE = "emails.db"

class EmailDatabase:
    def __init__(self):
        # Initialize database connection
        self.conn = sqlite3.connect(DB_FILE, check_same_thread=False)
        self.cursor = self.conn.cursor()
        self.create_tables()
        print(f"[DB] Connected to {DB_FILE}")

    def create_tables(self):
        # Create emails table with headers and auth results
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                gmail_id TEXT UNIQUE,
                sender TEXT,
                recipient TEXT,
                subject TEXT,
                body TEXT,
                received_date DATETIME,
                headers TEXT,                          -- raw headers
                auth_results TEXT,                     -- Authentication-Results header
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                status TEXT DEFAULT 'new'
            )
        ''')

        # Create analysis results table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email_id INTEGER,
                is_phishing BOOLEAN,
                confidence FLOAT,
                probability FLOAT,
                analysis_timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(email_id) REFERENCES emails(id)
            )
        ''')

        # Add missing columns if DB already existed
        self._ensure_column("emails", "headers", "TEXT")
        self._ensure_column("emails", "auth_results", "TEXT")

        self.conn.commit()
        print("[DB] Tables created/verified")

    def _ensure_column(self, table, column, col_type):
        # Ensure column exists for existing databases
        self.cursor.execute(f"PRAGMA table_info({table})")
        cols = [row[1] for row in self.cursor.fetchall()]
        if column not in cols:
            self.cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}")
            print(f"[DB] Added missing column {column} to {table}")

    def add_email(self, gmail_id, sender, recipient, subject, body, received_date, headers="", auth_results=""):
        # Add a new email to database
        try:
            self.cursor.execute('''
                INSERT INTO emails (gmail_id, sender, recipient, subject, body, received_date, headers, auth_results)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (gmail_id, sender, recipient, subject, body, received_date, headers, auth_results))
            self.conn.commit()
            email_id = self.cursor.lastrowid
            print(f"[DB] Saved email #{email_id}: {subject[:50]}")
            return email_id
        except sqlite3.IntegrityError:
            print(f"[DB] Email already exists (ID: {gmail_id})")
            return None

    def get_all_emails(self):
        # Get all emails from database
        self.cursor.execute('SELECT * FROM emails ORDER BY created_at DESC')
        return self.cursor.fetchall()

    def get_email_by_id(self, email_id):
        # Get single email by ID
        self.cursor.execute('SELECT * FROM emails WHERE id = ?', (email_id,))
        return self.cursor.fetchone()

    def save_analysis(self, email_id, is_phishing, confidence, probability):
        # Save analysis results for an email
        self.cursor.execute('''
            INSERT INTO analysis (email_id, is_phishing, confidence, probability)
            VALUES (?, ?, ?, ?)
        ''', (email_id, is_phishing, confidence, probability))
        self.conn.commit()
        print(f"[DB] Saved analysis for email #{email_id}")

    def delete_old_emails(self, minutes=10):
        # Delete emails older than X minutes based on received_date
        cutoff_time = datetime.now() - timedelta(minutes=minutes)
        self.cursor.execute('''
            DELETE FROM emails
            WHERE received_date < ?
        ''', (cutoff_time,))
        deleted_count = self.cursor.rowcount
        self.conn.commit()
        if deleted_count > 0:
            print(f"[DB] Deleted {deleted_count} old emails")

    def close(self):
        # Close database connection
        self.conn.close()
        print("[DB] Database closed")


# Initialize database when imported
db = EmailDatabase()
