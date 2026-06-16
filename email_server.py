from flask import Flask, jsonify
import imapclient
import email
from email import policy
from email.utils import parsedate_to_datetime
from datetime import datetime
import threading
import time
import os
from dotenv import load_dotenv
from email_system.database_email import db

load_dotenv()

app = Flask(__name__)

# Gmail settings
GMAIL_EMAIL = os.getenv("GMAIL_EMAIL")
GMAIL_PASSWORD = os.getenv("GMAIL_APP_PASSWORD")
IMAP_SERVER = "imap.gmail.com"

print(f"[EMAIL] Gmail: {GMAIL_EMAIL}")
print(f"[EMAIL] IMAP Server: {IMAP_SERVER}")


def _get_auth_results(msg):
    # extract Authentication-Results header (spf dkim dmarc)
    auth_header = msg.get("Authentication-Results", "")
    return auth_header if auth_header else ""


def _get_raw_headers(msg):
    # rebuild raw headers into a single string for storage
    headers = []
    for k, v in msg.items():
        headers.append(f"{k}: {v}")
    return "\n".join(headers)


def fetch_emails_from_gmail():
    # background job: fetch emails every 1 minute
    while True:
        try:
            print("\n[EMAIL] Checking Gmail... (1 min interval)")

            # connect to Gmail via IMAP
            with imapclient.IMAPClient(IMAP_SERVER) as client:
                client.login(GMAIL_EMAIL, GMAIL_PASSWORD)
                client.select_folder('INBOX', readonly=True)

                # get latest emails (all, not just unread)
                message_ids = client.search(['ALL'])

                if message_ids:
                    print(f"[EMAIL] Found {len(message_ids)} total emails")

                    # fetch each email (limit to last 20)
                    for msg_id in message_ids[-20:]:
                        try:
                            # fetch raw email bytes
                            raw_message = client.fetch([msg_id], ['BODY[]'])
                            email_bytes = raw_message[msg_id][b'BODY[]']

                            # parse email
                            msg = email.message_from_bytes(email_bytes, policy=policy.default)

                            # extract info
                            sender = msg.get('From', 'Unknown')
                            subject = msg.get('Subject', '(No Subject)')
                            recipient = GMAIL_EMAIL

                            # extract date
                            email_date = msg.get('Date')
                            if email_date:
                                try:
                                    received_date = parsedate_to_datetime(email_date)
                                except Exception:
                                    received_date = datetime.now()
                            else:
                                received_date = datetime.now()

                            # extract body
                            body_text = ""
                            if msg.is_multipart():
                                for part in msg.iter_parts():
                                    if part.get_content_type() == 'text/plain':
                                        body_text = part.get_content()
                                        break
                            else:
                                body_text = msg.get_content()

                            # limit body length
                            body_text = body_text[:5000] if body_text else ""

                            # extract auth results header and raw headers
                            auth_results = _get_auth_results(msg)
                            raw_headers = _get_raw_headers(msg)

                            # save into database with headers
                            db.add_email(
                                gmail_id=str(msg_id),
                                sender=sender,
                                recipient=recipient,
                                subject=subject,
                                body=body_text,
                                received_date=received_date,
                                headers=raw_headers,
                                auth_results=auth_results
                            )

                        except Exception as e:
                            print(f"[EMAIL] Error processing email: {e}")

                else:
                    print("[EMAIL] No emails found")

            # delete old emails (older than 60 minutes)
            db.delete_old_emails(minutes=60)

        except Exception as e:
            print(f"[EMAIL] Gmail connection failed: {e}")

        # wait 1 minute
        print("[EMAIL] Next check in 1 minute...")
        time.sleep(60)


# API ENDPOINTS

@app.route('/api/emails', methods=['GET'])
def get_emails():
    # get all emails from database
    try:
        emails = db.get_all_emails()

        result = []
        for email_row in emails:
            result.append({
                'id': email_row[0],
                'sender': email_row[2],
                'subject': email_row[4],
                'body': email_row[5][:300],
                'received_date': email_row[6],
                'headers': email_row[7],       #  raw headers
                'auth_results': email_row[8],  # Authentication-Results
                'status': email_row[10]        #  correct status index
            })

        return jsonify({'emails': result, 'count': len(result)})

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/email/<int:email_id>', methods=['GET'])
def get_email_detail(email_id):
    # get full email details
    try:
        email_row = db.get_email_by_id(email_id)

        if not email_row:
            return jsonify({'error': 'Email not found'}), 404

        return jsonify({
            'id': email_row[0],
            'sender': email_row[2],
            'recipient': email_row[3],
            'subject': email_row[4],
            'body': email_row[5],
            'received_date': email_row[6],
            'headers': email_row[7],        #  raw headers
            'auth_results': email_row[8],   # Authentication-Results
            'status': email_row[10]
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/health', methods=['GET'])
def health_check():
    # health check endpoint
    return jsonify({'status': 'running', 'timestamp': datetime.now().isoformat()})


if __name__ == '__main__':
    # start email fetcher in background
    print("\n[START] Starting email fetcher thread...")
    email_thread = threading.Thread(target=fetch_emails_from_gmail, daemon=True)
    email_thread.start()

    # start Flask server
    print("[START] Starting Flask server on http://localhost:5000")
    print("[START] Press Ctrl+C to stop\n")
    app.run(debug=False, port=5000)