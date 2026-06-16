import sqlite3
from typing import List, Dict, Any
from datetime import datetime, timedelta
import os

class EmailDatabaseHandler:
    """Handle existing emails.db integration"""
    
    def __init__(self, db_path: str = "emails.db"):
        self.db_path = db_path
        self.conn = None
        self.connect()
    
    def connect(self):
        """Connect to database"""
        try:
            self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            print(f"Connected to {self.db_path}")
        except Exception as e:
            print(f"Error connecting to database: {e}")
    
    def get_all_emails(self, limit: int = None) -> List[Dict]:
        """Fetch all emails from database"""
        try:
            cursor = self.conn.cursor()
            
            if limit:
                cursor.execute("SELECT * FROM emails ORDER BY created_at DESC LIMIT ?", (limit,))
            else:
                cursor.execute("SELECT * FROM emails ORDER BY created_at DESC")
            
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
        except Exception as e:
            print(f"Error fetching emails: {e}")
            return []
    
    def get_email_by_id(self, email_id: int) -> Dict:
        """Fetch specific email by ID"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("SELECT * FROM emails WHERE id = ?", (email_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
        except Exception as e:
            print(f"Error fetching email: {e}")
            return None
    
    def search_emails(self, search_term: str) -> List[Dict]:
        """Search emails by subject or sender"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("""
                SELECT * FROM emails 
                WHERE subject LIKE ? OR sender LIKE ?
                ORDER BY received_date DESC
            """, (f"%{search_term}%", f"%{search_term}%"))
            
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
        except Exception as e:
            print(f"Error searching emails: {e}")
            return []
    
    def get_email_count(self) -> int:
        """Get total number of emails"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM emails")
            return cursor.fetchone()[0]
        except Exception as e:
            print(f"Error counting emails: {e}")
            return 0
    
    def save_analysis_result(self, email_id: int, result: Dict) -> bool:
        """Save analysis result linked to original email"""
        try:
            cursor = self.conn.cursor()
            
            is_phishing = 1 if result['decision'] == 'PHISHING' else 0
            
            cursor.execute("""
                INSERT INTO analysis 
                (email_id, is_phishing, confidence, probability, analysis_timestamp)
                VALUES (?, ?, ?, ?, ?)
            """, (
                email_id,
                is_phishing,
                result['confidence'],
                result['model_score'],
                datetime.now()
            ))
            
            self.conn.commit()
            print(f"Analysis saved for email {email_id}")
            return True
        except Exception as e:
            print(f"Error saving analysis: {e}")
            return False
    
    def get_analysis_for_email(self, email_id: int) -> Dict:
        """Get analysis result for specific email"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("""
                SELECT * FROM analysis 
                WHERE email_id = ?
                ORDER BY analysis_timestamp DESC LIMIT 1
            """, (email_id,))
            
            row = cursor.fetchone()
            return dict(row) if row else None
        except Exception as e:
            print(f"Error fetching analysis: {e}")
            return None
    
    def get_all_analyses(self, limit: int = 50) -> List[Dict]:
        """Get all analysis results with email info"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("""
                SELECT a.*, e.sender, e.subject 
                FROM analysis a
                LEFT JOIN emails e ON a.email_id = e.id
                ORDER BY a.analysis_timestamp DESC
                LIMIT ?
            """, (limit,))
            
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
        except Exception as e:
            print(f"Error fetching analyses: {e}")
            return []
    
    def get_phishing_count(self) -> int:
        """Get count of phishing emails detected"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM analysis WHERE is_phishing = 1")
            return cursor.fetchone()[0]
        except Exception as e:
            print(f"Error counting phishing: {e}")
            return 0
    
    def get_legitimate_count(self) -> int:
        """Get count of legitimate emails"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM analysis WHERE is_phishing = 0")
            return cursor.fetchone()[0]
        except Exception as e:
            print(f"Error counting legitimate: {e}")
            return 0
    
    def get_analysis_stats(self) -> Dict:
        """Get analysis statistics"""
        try:
            phishing = self.get_phishing_count()
            legitimate = self.get_legitimate_count()
            total = phishing + legitimate
            
            return {
                'total': total,
                'phishing': phishing,
                'legitimate': legitimate,
                'phishing_percentage': (phishing / total * 100) if total > 0 else 0
            }
        except Exception as e:
            print(f"Error getting stats: {e}")
            return {}
    
    def get_average_confidence(self) -> float:
        """Get average confidence score"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("SELECT AVG(confidence) FROM analysis")
            result = cursor.fetchone()[0]
            return float(result) if result else 0.0
        except Exception as e:
            print(f"Error getting average confidence: {e}")
            return 0.0
    
    def delete_old_analyses(self, days: int = 30) -> int:
        """Delete analysis records older than X days"""
        try:
            cutoff_date = datetime.now() - timedelta(days=days)
            
            cursor = self.conn.cursor()
            cursor.execute("""
                DELETE FROM analysis 
                WHERE analysis_timestamp < ?
            """, (cutoff_date,))
            
            deleted_count = cursor.rowcount
            self.conn.commit()
            print(f"Deleted {deleted_count} analyses older than {days} days")
            return deleted_count
        except Exception as e:
            print(f"Error deleting old analyses: {e}")
            return 0
    
    def delete_analyses_by_risk(self, keep_phishing_only: bool = True) -> int:
        """Delete non-phishing analyses"""
        try:
            cursor = self.conn.cursor()
            
            if keep_phishing_only:
                cursor.execute("""
                    DELETE FROM analysis 
                    WHERE is_phishing = 0
                """)
            
            deleted_count = cursor.rowcount
            self.conn.commit()
            print(f"Deleted {deleted_count} non-phishing analyses")
            return deleted_count
        except Exception as e:
            print(f"Error deleting low risk analyses: {e}")
            return 0
    
    def get_database_size(self) -> Dict:
        """Get size of emails and analysis tables"""
        try:
            cursor = self.conn.cursor()
            
            cursor.execute("SELECT COUNT(*) FROM emails")
            email_count = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM analysis")
            analysis_count = cursor.fetchone()[0]
            
            db_file_size = os.path.getsize(self.db_path)
            db_size_mb = db_file_size / (1024 * 1024)
            
            return {
                'emails': email_count,
                'analyses': analysis_count,
                'total_size_mb': round(db_size_mb, 2)
            }
        except Exception as e:
            print(f"Error getting database size: {e}")
            return {}
    
    def vacuum_database(self) -> bool:
        """Clean up and optimize database file"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("VACUUM")
            self.conn.commit()
            print("Database optimized")
            return True
        except Exception as e:
            print(f"Error optimizing database: {e}")
            return False
    
    def cleanup_routine(self, days: int = 30, keep_phishing_only: bool = True) -> Dict:
        """Run full cleanup routine"""
        try:
            print("Starting cleanup routine...")
            
            before_size = self.get_database_size()
            print(f"Before cleanup: {before_size}")
            
            if keep_phishing_only:
                deleted = self.delete_analyses_by_risk()
            
            deleted_old = self.delete_old_analyses(days)
            
            self.vacuum_database()
            
            after_size = self.get_database_size()
            print(f"After cleanup: {after_size}")
            
            return {
                'before': before_size,
                'after': after_size,
                'deleted_analyses': deleted_old
            }
        except Exception as e:
            print(f"Error in cleanup routine: {e}")
            return {}
    
    def close(self):
        """Close database connection"""
        if self.conn:
            self.conn.close()
            print("Database connection closed")
            