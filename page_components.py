import streamlit as st  # Streamlit UI framework
import pandas as pd  # DataFrame handling for tables/history
from datetime import datetime  # For timestamps and report naming
import requests  # For calling the Flask API
import time  # For delays / timing (if needed elsewhere)


# -------- Helper: extract Authentication-Results --------  # Section header for auth extraction helpers
def extract_auth_results_from_raw_headers(raw_headers: str) -> str:  # Extract Authentication-Results line from raw headers text
    if not raw_headers:  # If headers are empty or None
        return ""  # Return empty string
    for line in raw_headers.splitlines():  # Loop through each header line
        if line.lower().startswith("authentication-results:"):  # Find the Authentication-Results header line (case-insensitive)
            return line  # Return the full matching line
    return ""  # If nothing found, return empty string


def extract_auth_results_from_header_obj(header_obj) -> str:  # Extract Authentication-Results from either header list or raw string
    """
    Supports:  # Explains supported formats
    - list of dict headers: [{'name': 'Authentication-Results', 'value': '...'}]  # Example list-of-dicts format
    - raw string headers  # Example raw string format
    """  # End docstring
    if isinstance(header_obj, list):  # If headers are a list (likely list of dicts)
        for h in header_obj:  # Loop through each header dict
            if h.get("name", "").lower() == "authentication-results":  # Check for Authentication-Results header by name
                return h.get("value", "")  # Return the header value
        return ""  # Return empty if not found in list
    if isinstance(header_obj, str):  # If headers are provided as one raw string
        return extract_auth_results_from_raw_headers(header_obj)  # Reuse the raw header parsing helper
    return ""  # For unsupported types, return empty string


# -------- Helper: parse EML files --------  # Section header for EML parsing
def parse_eml(uploaded_file):  # Parse an uploaded .eml file and extract fields
    import email  # Python email parsing library (imported locally)
    from email import policy  # Email parsing policies (imported locally)

    try:  # Start parsing with error handling
        raw = uploaded_file.read()  # Read full uploaded file bytes

        try:  # Try decoding as UTF-8 first
            text = raw.decode("utf-8")  # Decode bytes to string using UTF-8
        except Exception:  # If UTF-8 decoding fails
            text = raw.decode("latin-1")  # Fallback decode using latin-1

        msg = email.message_from_string(text, policy=policy.default)  # Build an email.message object from text

        subject = msg.get("Subject", "")  # Extract Subject header
        from_addr = msg.get("From", "")  # Extract From header
        to_addr = msg.get("To", "")  # Extract To header
        reply_to = msg.get("Reply-To", "")  # Extract Reply-To header
        date = msg.get("Date", "")  # Extract Date header
        auth_results = msg.get("Authentication-Results", "")  # Extract Authentication-Results header (if present)

        body = ""  # Initialize body text

        if msg.is_multipart():  # If the email has multiple parts (attachments / html + text)
            for part in msg.walk():  # Walk through all parts in the email
                content_type = part.get_content_type()  # Get the MIME type of this part

                if content_type == "text/plain":  # Prefer plain text part first
                    try:  # Try reading content directly
                        body = part.get_content()  # Get the plain text content
                    except Exception:  # If direct content access fails
                        payload = part.get_payload(decode=True)  # Decode the payload bytes
                        body = payload.decode("utf-8", errors="ignore") if payload else ""  # Decode bytes to string safely
                    break  # Stop once we found the first text/plain part

                elif content_type == "text/html" and not body:  # If no plain text found yet, allow HTML as fallback
                    try:  # Try reading html content directly
                        body = part.get_content()  # Get the HTML content
                    except Exception:  # If direct content access fails
                        payload = part.get_payload(decode=True)  # Decode payload bytes
                        body = payload.decode("utf-8", errors="ignore") if payload else ""  # Decode bytes to string safely
        else:  # If email is not multipart (single body only)
            try:  # Try reading single-part content directly
                body = msg.get_content()  # Extract content text
            except Exception:  # If that fails
                payload = msg.get_payload(decode=True)  # Decode payload bytes
                body = payload.decode("utf-8", errors="ignore") if payload else ""  # Decode bytes to string safely

        return {  # Return parsed email fields as a dict
            "subject": subject or "",  # Ensure subject is a string
            "from": from_addr or "",  # Ensure from is a string
            "to": to_addr or "",  # Ensure to is a string
            "reply_to": reply_to or "",  # Ensure reply-to is a string
            "body": body or "",  # Ensure body is a string
            "date": date or "",  # Ensure date is a string
            "auth_results": auth_results or ""  # Ensure auth results is a string
        }  # End return dict

    except Exception as e:  # Catch any parsing errors
        st.error(f"Error parsing EML file: {str(e)}")  # Show error message in Streamlit UI
        return None  # Return None to indicate failure


# Page for analyzing emails manually  # Section header for manual analysis page
def page_analyze(detector):  # Streamlit page to manually input an email and analyze it
    st.markdown("<div class='input-section'>", unsafe_allow_html=True)  # Start a styled container block
    st.markdown("<span class='section-title'>Analyze Email</span>", unsafe_allow_html=True)  # Page title styling
    st.write("Enter email details to check for phishing.")  # Short page description
    st.markdown("")  # Add spacing

    # Input fields for email metadata  # Section header for metadata inputs
    col1, col2 = st.columns(2)  # Create two columns
    with col1:  # Left column
        st.markdown("<span class='input-label'>Subject</span>", unsafe_allow_html=True)  # Label for subject input
        subject = st.text_input("", placeholder="Email subject", key="email_subject", label_visibility="collapsed")  # Subject input field
    with col2:  # Right column
        st.markdown("<span class='input-label'>From</span>", unsafe_allow_html=True)  # Label for from input
        from_addr = st.text_input("", placeholder="sender@example.com", key="email_from", label_visibility="collapsed")  # From input field

    # Additional email fields  # Section header for to/reply-to inputs
    col3, col4 = st.columns(2)  # Create two more columns
    with col3:  # Left column
        st.markdown("<span class='input-label'>To</span>", unsafe_allow_html=True)  # Label for to input
        to_addr = st.text_input("", placeholder="recipient@example.com", key="email_to", label_visibility="collapsed")  # To input field
    with col4:  # Right column
        st.markdown("<span class='input-label'>Reply-To</span>", unsafe_allow_html=True)  # Label for reply-to input
        reply_to = st.text_input("", placeholder="(optional)", key="email_replyto", label_visibility="collapsed")  # Reply-To input field

    # Email body input  # Section header for body input
    st.markdown("<span class='input-label'>Email Body</span>", unsafe_allow_html=True)  # Label for body input
    body = st.text_area(  # Multi-line text input for email body
        "",  # No visible label (we already render our own label above)
        height=250,  # Height of the text area
        placeholder="Paste email body here...",  # Placeholder text
        key="email_body",  # Session key for this field
        label_visibility="collapsed"  # Hide default Streamlit label
    )  # End text area

    # Optional raw headers input (auto-parse Authentication-Results)  # Section header for raw header input
    st.markdown("<span class='input-label'>Raw Email Headers (optional)</span>", unsafe_allow_html=True)  # Label for headers input
    raw_headers = st.text_area(  # Multi-line text input for raw headers
        "",  # No visible label (we already render our own label above)
        height=120,  # Height of the headers text area
        placeholder="Paste full email headers here (optional). We'll auto-read DKIM/SPF/DMARC.",  # Placeholder guidance
        key="email_raw_headers",  # Session key for this field
        label_visibility="collapsed"  # Hide default Streamlit label
    )  # End text area

    st.markdown("")  # Add spacing

    # Analyze button with validation  # Section header for analyze action
    if st.button("Analyze Email", use_container_width=True, key="analyze_btn"):  # When user clicks Analyze
        if not body.strip():  # Validate that body is not empty
            st.warning("Please enter email body to analyze")  # Show warning if empty
        else:  # If body is provided
            # Extract auth results if headers provided  # Section header for auth extraction
            auth_results = extract_auth_results_from_raw_headers(raw_headers)  # Pull Authentication-Results line from raw headers

            # Perform prediction  # Section header for running detector
            with st.spinner("Analyzing email..."):  # Show loading spinner while processing
                try:  # Try importing UI helpers from src package
                    from src.ui_components import display_result, display_email_statistics  # Import display helper functions
                except ImportError:  # If src package import fails (alternate layout)
                    from ui_components import display_result, display_email_statistics  # Fallback import

                result = detector.predict(  # Run the phishing detection model + rules
                    subject=subject,  # Pass subject input
                    from_addr=from_addr,  # Pass from address input
                    to_addr=to_addr,  # Pass to address input
                    reply_to=reply_to,  # Pass reply-to input
                    body=body,  # Pass email body input
                    date="",  # Date not used here
                    email_id=None,  # No DB email ID (manual analysis)
                    save_to_db=False,  # Do not save manual analysis to DB
                    auth_results_header=auth_results  # Pass auth header line for SPF/DKIM/DMARC parsing
                )  # End predict call

                # Display results  # Section header for showing results
                display_result(result)  # Show the recommendation, probability, explanations, etc.

                # Add to session history  # Save this analysis to in-memory history list
                st.session_state.history.append({  # Add a new history record dict
                    "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),  # Current timestamp string
                    "From": (from_addr or "Unknown")[:30],  # Store From value truncated
                    "Subject": (subject or "No subject")[:40],  # Store Subject value truncated
                    "Result": "Phishing" if result["recommendation"] == "BLOCK" else (  # Map recommendation to display label
                        "Suspicious" if result["recommendation"] == "REVIEW" else "Legitimate"  # Continue mapping logic
                    ),  # End Result mapping
                    "Probability": f"{result['probability'] * 100:.1f}%"  # Store adjusted probability as percent string
                })  # End history append

                # Display email statistics  # Section header for body stats
                display_email_statistics(body)  # Show stats like length/words/etc.

    st.markdown("</div>", unsafe_allow_html=True)  # Close styled container block


# Page for uploading EML files  # Section header for EML upload page
def page_upload(detector):  # Streamlit page to upload and analyze a .eml file
    st.markdown("<div class='input-section'>", unsafe_allow_html=True)  # Start styled container
    st.markdown("<span class='section-title'>Upload EML File</span>", unsafe_allow_html=True)  # Page title
    st.write("Upload a .eml file exported from your email client.")  # Page description
    st.markdown("")  # Add spacing

    # File uploader widget  # Section header for file input
    uploaded_file = st.file_uploader("Select EML file", type=["eml"])  # Let user choose a .eml file

    if uploaded_file:  # If a file was uploaded
        # Parse EML file  # Section header for parsing
        parsed = parse_eml(uploaded_file)  # Extract subject/from/to/body/etc.

        if parsed:  # If parsing succeeded
            # Display email details  # Section header for showing parsed fields
            st.markdown("#### Email Details")  # Display header

            col1, col2 = st.columns(2)  # Two columns for metadata
            with col1:  # Left column fields
                st.write(f"**From:** {parsed['from'][:80] if parsed['from'] else 'N/A'}")  # Show from
                st.write(f"**To:** {parsed['to'][:80] if parsed['to'] else 'N/A'}")  # Show to
            with col2:  # Right column fields
                st.write(f"**Subject:** {parsed['subject'][:80] if parsed['subject'] else 'N/A'}")  # Show subject
                st.write(f"**Reply-To:** {parsed['reply_to'][:80] if parsed['reply_to'] else 'N/A'}")  # Show reply-to

            # Show email body in expandable section  # Section header for body display
            with st.expander("View Email Body", expanded=True):  # Expandable UI for body
                st.text_area(  # Display the body in a disabled text area
                    "Parsed Email Body",  # Label (hidden by label_visibility below)
                    value=parsed["body"][:3000],  # Show first 3000 chars
                    height=350,  # Height of the text area
                    disabled=True,  # Prevent editing
                    label_visibility="collapsed"  # Hide label
                )  # End text area
                if len(parsed["body"]) > 3000:  # If body is longer than shown
                    st.caption(f"Showing first 3000 of {len(parsed['body'])} characters")  # Show caption about truncation

            st.markdown("")  # Add spacing

            # Analyze button for uploaded file  # Section header for analyze action
            if st.button("Analyze This Email", use_container_width=True, key="upload_analyze"):  # When user clicks analyze
                with st.spinner("Analyzing email..."):  # Show spinner while analyzing
                    try:  # Try importing display helpers from src package
                        from src.ui_components import display_result, display_email_statistics  # Import display functions
                    except ImportError:  # If import fails
                        from ui_components import display_result, display_email_statistics  # Fallback import

                    result = detector.predict(  # Run prediction on parsed EML data
                        subject=parsed["subject"],  # Pass parsed subject
                        from_addr=parsed["from"],  # Pass parsed from
                        to_addr=parsed["to"],  # Pass parsed to
                        reply_to=parsed["reply_to"],  # Pass parsed reply-to
                        body=parsed["body"],  # Pass parsed body
                        date=parsed["date"],  # Pass parsed date
                        email_id=None,  # No DB email ID for uploaded analysis
                        save_to_db=False,  # Do not save this analysis automatically
                        auth_results_header=parsed.get("auth_results", "")  # Pass parsed Authentication-Results if available
                    )  # End predict call

                    # Display results  # Section header for showing results
                    display_result(result)  # Show recommendation and details

                    # Add to session history  # Save analysis to session history
                    st.session_state.history.append({  # Add history record
                        "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),  # Current timestamp
                        "From": (parsed["from"] or "Unknown")[:30],  # Truncated from
                        "Subject": (parsed["subject"] or "No subject")[:40],  # Truncated subject
                        "Result": "Phishing" if result["recommendation"] == "BLOCK" else (  # Map recommendation to label
                            "Suspicious" if result["recommendation"] == "REVIEW" else "Legitimate"  # Continue mapping
                        ),  # End mapping
                        "Probability": f"{result['probability'] * 100:.1f}%"  # Store adjusted probability percent
                    })  # End history append

                    # Display statistics  # Section header for body stats
                    display_email_statistics(parsed["body"])  # Show email body stats
    else:  # If no file uploaded yet
        st.info("Upload a .eml file to get started")  # Show info message

    st.markdown("</div>", unsafe_allow_html=True)  # Close styled container


# Page for analyzing emails from mail server  # Section header for mail server page
def page_mail_server(detector):  # Streamlit page to fetch emails from a Flask API and analyze them
    FLASK_API = "http://localhost:5000/api/emails"  # Flask endpoint for fetching emails

    st.markdown("<div class='input-section'>", unsafe_allow_html=True)  # Start styled container
    st.markdown("<span class='section-title'>Mail Server Inbox (Flask)</span>", unsafe_allow_html=True)  # Page title
    st.write("Scan emails from your mail server")  # Page description
    st.markdown("")  # Add spacing

    # Refresh button  # Section header for refresh action
    if st.button("Refresh Inbox", use_container_width=True, key="refresh_mail"):  # Refresh UI and re-fetch emails
        st.rerun()  # Force Streamlit to rerun the script

    try:  # Wrap API fetch in try/except
        # Fetch emails from Flask API  # Section header for fetching
        resp = requests.get(FLASK_API, timeout=5)  # Call Flask API with a short timeout
        data = resp.json()  # Parse JSON response
        emails = data.get("emails", [])  # Extract emails list from JSON

        if not emails:  # If inbox is empty
            st.info("No emails found in inbox")  # Show info message
        else:  # If emails exist
            st.write(f"Total emails: **{len(emails)}**")  # Show total number of emails
            st.markdown("")  # Add spacing

            # Display each email in expandable section  # Loop through email list
            for email in emails:  # Iterate through each email dict
                email_id = email["id"]  # Extract unique ID
                subject = email.get("subject", "(No Subject)")  # Extract subject with fallback
                from_addr = email.get("sender", "Unknown")  # Extract sender with fallback
                body = email.get("body", "")  # Extract body with fallback

                # Try to get Authentication-Results from different possible fields  # Auth header detection logic
                auth_results = email.get("auth_results", "")  # Try direct auth_results field first
                if not auth_results:  # If missing
                    auth_results = extract_auth_results_from_header_obj(email.get("headers", ""))  # Try headers object
                if not auth_results:  # If still missing
                    auth_results = extract_auth_results_from_header_obj(email.get("raw_headers", ""))  # Try raw_headers

                # Expandable email container  # UI container per email
                with st.expander(f"{subject} | {from_addr}"):  # Expandable block label
                    try:  # Wrap UI and analysis actions
                        # Display email body  # Show body preview
                        st.markdown("**Email Body:**")  # Body label
                        st.text_area(  # Disabled text area to show body snippet
                            "Mail Body",  # Label (hidden)
                            value=body[:1000],  # Show first 1000 chars
                            height=250,  # Text area height
                            disabled=True,  # Prevent editing
                            label_visibility="collapsed"  # Hide label
                        )  # End text area
                        if len(body) > 1000:  # If body longer than preview
                            st.caption(f"Showing first 1000 of {len(body)} characters")  # Show truncation caption

                        st.markdown("")  # Spacing

                        # Analyze button  # Section header for analyze action
                        if st.button(f"Analyze - {subject[:30]}", key=f"analyze_{email_id}"):  # Per-email analyze button
                            with st.spinner("Analyzing..."):  # Show spinner during analysis
                                try:  # Try importing display helper
                                    from src.ui_components import display_result  # Import display_result from src
                                except ImportError:  # Fallback if src import fails
                                    from ui_components import display_result  # Import display_result from local file

                                # Run prediction with fast mode and auto-save  # Predict + save in DB
                                result = detector.predict(  # Run detector prediction
                                    subject=subject,  # Email subject
                                    from_addr=from_addr,  # Email sender
                                    to_addr="",  # To not provided in inbox view
                                    reply_to="",  # Reply-to not provided in inbox view
                                    body=body,  # Email body
                                    date="",  # Date not provided in inbox view
                                    email_id=email_id,  # Use DB email ID for saving analysis
                                    save_to_db=True,  # Save analysis to database
                                    fast_mode=True,  # Skip VirusTotal scanning in fast mode (per your detector logic)
                                    auth_results_header=auth_results  # Pass extracted Authentication-Results
                                )  # End predict call

                                # Display results  # Section header for showing results
                                display_result(result)  # Show recommendation and details in UI

                                # Add to session history  # Record in UI history list
                                st.session_state.history.append({  # Append history record
                                    "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),  # Current time
                                    "From": from_addr[:30],  # Truncated sender
                                    "Subject": subject[:40],  # Truncated subject
                                    "Result": "Phishing" if result["recommendation"] == "BLOCK" else (  # Map recommendation to label
                                        "Suspicious" if result["recommendation"] == "REVIEW" else "Legitimate"  # Continue mapping
                                    ),  # End mapping
                                    "Probability": f"{result['probability'] * 100:.1f}%",  # Adjusted probability as percent
                                    "Email ID": email_id  # Store email id in history record
                                })  # End history append

                                st.success("Analysis saved to database!")  # Show success message after saving

                    except Exception as e:  # Catch errors during UI rendering or analysis
                        st.error(f"Error analyzing: {str(e)}")  # Show error in UI

    except Exception as e:  # Catch API fetch errors
        st.error(f"Mail server error: {str(e)}")  # Show error message
        st.info("Make sure Flask API is running on http://localhost:5000")  # Suggest starting Flask API

    st.markdown("</div>", unsafe_allow_html=True)  # Close styled container


# Page for displaying analysis history  # Section header for history page
def page_history():  # Streamlit page showing past analyses in the current session
    st.markdown("<div class='result-container'>", unsafe_allow_html=True)  # Start styled container
    st.markdown("<span class='section-title'>Analysis History</span>", unsafe_allow_html=True)  # Page title

    if st.session_state.history:  # If there are history records
        # Display history table  # Section header for history table
        df = pd.DataFrame(st.session_state.history)  # Convert history list into a DataFrame
        st.dataframe(df, use_container_width=True, hide_index=True)  # Show table in UI

        # Display summary metrics  # Section header for metrics
        c1, c2, c3 = st.columns(3)  # Create 3 metric columns
        total = len(st.session_state.history)  # Total analyses in session
        phishing = sum(1 for h in st.session_state.history if h["Result"] == "Phishing")  # Count phishing results

        c1.metric("Total Analyzed", total)  # Display total count
        c2.metric("Phishing", phishing)  # Display phishing count
        c3.metric("Legitimate", total - phishing)  # Display legitimate count

        st.markdown("")  # Spacing

        # Database statistics section  # Section header for DB stats
        st.markdown("### Database Statistics")  # Title for DB statistics

        try:  # Wrap DB stats lookup in try/except
            if hasattr(st.session_state.detector, 'db_handler') and st.session_state.detector.db_handler:  # Check detector has DB handler
                db = st.session_state.detector.db_handler  # Get DB handler

                # Get database statistics  # Fetch aggregated DB stats
                stats = db.get_analysis_stats()  # Get counts from DB
                size = db.get_database_size()  # Get DB size info

                # Display database metrics  # Display DB metrics in 4 columns
                col1, col2, col3, col4 = st.columns(4)  # Create 4 metric columns
                col1.metric("Total in DB", stats.get('total', 0))  # Total analyses in DB
                col2.metric("Phishing in DB", stats.get('phishing', 0))  # Phishing in DB
                col3.metric("Legitimate in DB", stats.get('legitimate', 0))  # Legitimate in DB
                col4.metric("DB Size", f"{size.get('total_size_mb', 0)} MB")  # DB size in MB string

                st.markdown("")  # Spacing

                # Toggle analytics view  # Button to toggle DB analytics view
                if st.button("View Database Analytics", use_container_width=True):  # Toggle show/hide state
                    st.session_state.show_db_analytics = not st.session_state.get("show_db_analytics", False)  # Flip boolean state

                # Display recent analyses if toggled  # Conditional UI for recent analyses
                if st.session_state.get("show_db_analytics", False):  # If toggled on
                    st.markdown("#### Recent Analyses")  # Sub-header for recent analyses
                    recent = db.get_all_analyses(limit=10)  # Get last 10 analyses from DB
                    if recent:  # If any results returned
                        recent_df = pd.DataFrame(recent)  # Convert to DataFrame
                        st.dataframe(recent_df, use_container_width=True, hide_index=True)  # Show recent analyses table
                    else:  # If no DB results
                        st.info("No analyses in database yet")  # Show info message
        except Exception as e:  # Catch DB errors
            st.warning(f"Could not load database stats: {str(e)}")  # Show warning message

        st.markdown("")  # Spacing

        # Clear history button  # Button to clear session history
        if st.button("Clear History", use_container_width=True):  # On click, clear history
            st.session_state.history = []  # Reset history list
            st.rerun()  # Rerun to refresh UI
    else:  # If no history exists
        st.info("No history yet")  # Show info message

    st.markdown("</div>", unsafe_allow_html=True)  # Close styled container


# Page for database analytics  # Section header for database analytics page
def page_database_analytics(detector):  # Streamlit page to view/export analyses stored in DB
    st.markdown("<div class='result-container'>", unsafe_allow_html=True)  # Start styled container
    st.markdown("<span class='section-title'>Database Analytics</span>", unsafe_allow_html=True)  # Page title
    st.write("View and export all analyses stored in the database.")  # Page description
    st.markdown("")  # Spacing

    try:  # Wrap DB analytics in try/except
        if not (hasattr(detector, 'db_handler') and detector.db_handler):  # If no DB handler exists
            st.warning("No database connection found.")  # Warn user
            st.markdown("</div>", unsafe_allow_html=True)  # Close container
            return  # Exit function early

        db = detector.db_handler  # Store db handler reference

        # Summary metrics  # Section header for summary metrics
        stats = db.get_analysis_stats()  # Get aggregated counts
        size = db.get_database_size()  # Get DB size info

        col1, col2, col3, col4 = st.columns(4)  # Create 4 columns for metrics
        col1.metric("Total Analyses", stats.get('total', 0))  # Total analyses count
        col2.metric("Phishing", stats.get('phishing', 0))  # Total phishing count
        col3.metric("Legitimate", stats.get('legitimate', 0))  # Total legitimate count
        col4.metric("DB Size", f"{size.get('total_size_mb', 0)} MB")  # Show DB size

        st.markdown("")  # Spacing

        # Phishing rate  # Section header for phishing rate
        total = stats.get('total', 0)  # Total record count
        if total > 0:  # Avoid divide by zero
            phishing_rate = stats.get('phishing', 0) / total * 100  # Calculate phishing rate percent
            st.progress(phishing_rate / 100, text=f"Phishing Rate: {phishing_rate:.1f}%")  # Show progress bar

        st.markdown("")  # Spacing

        # Recent analyses table  # Section header for recent analyses view
        st.markdown("### Recent Analyses")  # Table section title
        limit = st.slider("Number of records to show", min_value=5, max_value=100, value=20, step=5)  # Slider for record limit

        recent = db.get_all_analyses(limit=limit)  # Fetch recent analysis records from DB

        if recent:  # If results exist
            df = pd.DataFrame(recent)  # Convert to DataFrame
            st.dataframe(df, use_container_width=True, hide_index=True)  # Show table

            st.markdown("")  # Spacing

            # Export to CSV  # Section header for CSV export
            csv = df.to_csv(index=False).encode("utf-8")  # Convert DataFrame to CSV bytes
            st.download_button(  # Download button for CSV file
                label="Export to CSV",  # Button label
                data=csv,  # CSV bytes
                file_name=f"phishing_analyses_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",  # Auto-generated file name
                mime="text/csv",  # MIME type
                use_container_width=True  # Full width button
            )  # End download button

            # Export to PDF  # Section header for PDF export
            st.markdown("")  # Spacing
            if st.button("Generate PDF Report", use_container_width=True):  # Button to generate PDF report
                with st.spinner("Generating PDF..."):  # Spinner while generating PDF
                    try:  # Wrap PDF generation in try/except
                        pdf_buffer = generate_pdf(recent)  # Generate PDF into a buffer
                        st.download_button(  # Download button for PDF
                            label="Download PDF Report",  # Button label
                            data=pdf_buffer,  # PDF buffer
                            file_name=f"phishing_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",  # Auto-generated PDF file name
                            mime="application/pdf",  # MIME type
                            use_container_width=True  # Full width button
                        )  # End download button
                    except Exception as e:  # Catch PDF errors
                        st.error(f"Could not generate PDF: {str(e)}")  # Show error message
                        st.info("Make sure 'reportlab' is installed: pip install reportlab")  # Suggest installing dependency
        else:  # If no records in DB
            st.info("No analyses in database yet. Start analyzing emails to populate the database.")  # Info message

    except Exception as e:  # Catch DB analytics errors
        st.error(f"Database error: {str(e)}")  # Show error message

    st.markdown("</div>", unsafe_allow_html=True)  # Close styled container


# Page for learning about phishing  # Section header for learn page
def page_learn():  # Streamlit page that explains phishing and safety tips
    st.markdown("<div class='result-container'>", unsafe_allow_html=True)  # Start styled container
    st.markdown("<span class='section-title'>Learn About Phishing</span>", unsafe_allow_html=True)  # Page title
    st.markdown("")  # Spacing

    st.markdown("### What is Phishing?")  # Section header
    st.write(  # Paragraph explaining phishing
        "Phishing is a type of cyberattack where attackers impersonate legitimate organizations "  # Sentence part 1
        "via email to trick people into revealing sensitive information such as passwords, credit card "  # Sentence part 2
        "numbers, or personal data."  # Sentence part 3
    )  # End write

    st.markdown("")  # Spacing
    st.markdown("### Common Phishing Red Flags")  # Section header

    col1, col2 = st.columns(2)  # Two columns for red flags

    with col1:  # Left column red flags
        st.error("**Urgency & Pressure**\nEmails that demand immediate action or threaten consequences.")  # Red flag 1
        st.error("**Suspicious Links**\nURLs that don't match the claimed sender's domain.")  # Red flag 2
        st.error("**Generic Greetings**\nUsing 'Dear Customer' instead of your actual name.")  # Red flag 3

    with col2:  # Right column red flags
        st.error("**Mismatched Sender**\nThe From address doesn't match the organization's real domain.")  # Red flag 4
        st.error("**Unexpected Attachments**\nFiles you weren't expecting, especially .exe, .zip, or Office files.")  # Red flag 5
        st.error("**Poor Grammar**\nSpelling mistakes and odd phrasing are common phishing signs.")  # Red flag 6

    st.markdown("")  # Spacing
    st.markdown("### How Our Model Works")  # Section header

    st.info(  # Info box describing the system
        "This tool uses a **Hybrid Semi-Supervised LSTM Deep Learning Model** trained on thousands "  # Sentence part 1
        "of real phishing and legitimate emails. It analyzes:\n\n"  # Sentence part 2
        "- **Email content** — body text, subject line, and urgency signals\n"  # Bullet 1
        "- **Sender metadata** — From address, Reply-To mismatches\n"  # Bullet 2
        "- **Authentication headers** — SPF, DKIM, and DMARC results\n"  # Bullet 3
        "- **Embedded URLs** — checked against VirusTotal for known threats"  # Bullet 4
    )  # End info

    st.markdown("")  # Spacing
    st.markdown("### Tips to Stay Safe")  # Section header

    tips = [  # List of safety tips
        "Never click links in unsolicited emails — go directly to the website instead.",  # Tip 1
        "Verify the sender's email address carefully, not just the display name.",  # Tip 2
        "Enable multi-factor authentication (MFA) on all important accounts.",  # Tip 3
        "When in doubt, contact the organization directly using official contact info.",  # Tip 4
        "Keep your email client and security software up to date.",  # Tip 5
        "Report phishing emails to your IT team or email provider.",  # Tip 6
    ]  # End tips list

    for i, tip in enumerate(tips, 1):  # Loop over tips with numbering starting at 1
        st.success(f"**{i}.** {tip}")  # Display each tip as a success message

    st.markdown("</div>", unsafe_allow_html=True)  # Close styled container


# Page for model information  # Section header for model info page
def page_model_info():  # Streamlit page showing model architecture and files
    st.markdown("<div class='result-container'>", unsafe_allow_html=True)  # Start styled container
    st.markdown("<span class='section-title'>Model Information</span>", unsafe_allow_html=True)  # Page title
    st.markdown("")  # Spacing

    st.markdown("### Architecture")  # Section header
    st.info(  # Info box about architecture
        "**Hybrid Semi-Supervised LSTM Deep Learning Model**\n\n"  # Title line
        "The model combines a Long Short-Term Memory (LSTM) neural network with traditional "  # Sentence part 1
        "machine learning heuristics to classify emails as phishing or legitimate."  # Sentence part 2
    )  # End info box

    st.markdown("")  # Spacing
    st.markdown("### Model Components")  # Section header

    col1, col2 = st.columns(2)  # Two columns for components

    with col1:  # Left column components
        st.markdown("**LSTM Neural Network**")  # Component title
        st.write("Processes email text sequences to capture contextual patterns and language signals common in phishing emails.")  # Component description

        st.markdown("**Text Preprocessing**")  # Component title
        st.write("Tokenization, stopword removal, and embedding of email body and subject for model input.")  # Component description

    with col2:  # Right column components
        st.markdown("**Hard Indicator Rules**")  # Component title
        st.write("Rule-based checks for known phishing patterns: mismatched Reply-To, suspicious domains, and urgency keywords.")  # Component description

        st.markdown("**VirusTotal Integration**")  # Component title
        st.write("URLs extracted from emails are optionally scanned against the VirusTotal threat intelligence database.")  # Component description

    st.markdown("")  # Spacing
    st.markdown("### Decision Logic")  # Section header

    st.markdown("""  # Markdown table showing meaning of recommendations
| Recommendation | Meaning |
|---|---|
| **BLOCK** | High confidence phishing — do not interact |
| **REVIEW** | Suspicious — manual review recommended |
| **ALLOW** | Likely legitimate |
""")  # End markdown block

    st.markdown("")  # Spacing
    st.markdown("### Authentication Checks")  # Section header
    st.write("The model parses `Authentication-Results` headers to verify:")  # Explain what headers are used for

    auth_checks = {  # Dictionary of auth check descriptions
        "SPF": "Sender Policy Framework — verifies the sending server is authorized for the domain.",  # SPF explanation
        "DKIM": "DomainKeys Identified Mail — verifies the email hasn't been tampered with in transit.",  # DKIM explanation
        "DMARC": "Domain-based Message Authentication — policy enforcement for SPF and DKIM.",  # DMARC explanation
    }  # End dict

    for check, description in auth_checks.items():  # Loop through auth checks
        st.markdown(f"**{check}:** {description}")  # Display each check description

    st.markdown("")  # Spacing
    st.markdown("### Model Files")  # Section header

    try:  # Try listing model files from local folder
        import os  # OS module (imported locally)
        models_dir = "models"  # Directory name for model files
        if os.path.exists(models_dir):  # Check if models folder exists
            files = os.listdir(models_dir)  # List all files in models directory
            if files:  # If there are files
                st.write("Files found in `models/` directory:")  # Title
                for f in sorted(files):  # Loop through sorted file list
                    size_kb = os.path.getsize(os.path.join(models_dir, f)) / 1024  # Get file size in KB
                    st.write(f"- `{f}` ({size_kb:.1f} KB)")  # Display file name and size
            else:  # If folder exists but empty
                st.warning("No model files found in `models/` directory.")  # Warn user
        else:  # If folder does not exist
            st.warning("`models/` directory not found.")  # Warn user
    except Exception as e:  # Catch any file listing errors
        st.warning(f"Could not list model files: {str(e)}")  # Show warning

    st.markdown("</div>", unsafe_allow_html=True)  # Close styled container


# Function to generate PDF report  # Section header for PDF generation
def generate_pdf(analyses):  # Generate a PDF report using reportlab from analysis data
    from io import BytesIO  # In-memory buffer for PDF bytes
    from reportlab.lib.pagesizes import letter  # Page size settings
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle  # Styles for text
    from reportlab.lib.units import inch  # Unit conversion for spacing
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer  # PDF layout components
    from reportlab.lib import colors  # Colors for tables/text
    from reportlab.lib.enums import TA_CENTER  # Text alignment constant

    buffer = BytesIO()  # Create a buffer to store PDF bytes
    doc = SimpleDocTemplate(buffer, pagesize=letter)  # Create the PDF document template
    elements = []  # List of PDF elements to add
    styles = getSampleStyleSheet()  # Load default style sheet

    title_style = ParagraphStyle(  # Custom style for the title
        'CustomTitle',  # Style name
        parent=styles['Heading1'],  # Base style
        fontSize=24,  # Title font size
        textColor=colors.HexColor('#1f2937'),  # Title color
        spaceAfter=30,  # Space after title
        alignment=TA_CENTER  # Center align title
    )  # End title style
    elements.append(Paragraph("Phishing Detection Analysis Report", title_style))  # Add title paragraph
    elements.append(Spacer(1, 0.3 * inch))  # Add vertical spacing

    date_style = ParagraphStyle(  # Custom style for the generated date line
        'DateStyle',  # Style name
        parent=styles['Normal'],  # Base style
        fontSize=10,  # Smaller font
        textColor=colors.grey,  # Grey text color
        alignment=TA_CENTER  # Center align date
    )  # End date style
    elements.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", date_style))  # Add generated timestamp
    elements.append(Spacer(1, 0.3 * inch))  # Add vertical spacing

    if analyses:  # If analyses list is not empty
        valid_analyses = [a for a in analyses if a]  # Filter out any None/empty entries

        if valid_analyses:  # If there are valid analysis dicts
            total = len(valid_analyses)  # Count total valid analyses
            phishing = sum(1 for a in valid_analyses if a.get('is_phishing'))  # Count phishing analyses
            legitimate = total - phishing  # Compute legitimate count
            avg_confidence = sum((a.get('confidence') or 0) for a in valid_analyses) / total if total > 0 else 0  # Average confidence value

            summary_data = [  # Table data for summary section
                ['Metric', 'Value'],  # Header row
                ['Total Analyses', str(total)],  # Total analyses row
                ['Phishing Detected', f"{phishing} ({phishing/total*100:.1f}%)"],  # Phishing row with percent
                ['Legitimate', f"{legitimate} ({legitimate/total*100:.1f}%)"],  # Legitimate row with percent
                ['Average Confidence', f"{avg_confidence:.2f}%"],  # Average confidence row
            ]  # End summary data

            summary_table = Table(summary_data, colWidths=[3 * inch, 2 * inch])  # Create summary table with column widths
            summary_table.setStyle(TableStyle([  # Apply table styling
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2563eb')),  # Header background color
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),  # Header text color
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),  # Left align all cells
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),  # Header font bold
                ('FONTSIZE', (0, 0), (-1, 0), 12),  # Header font size
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),  # Header padding
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),  # Body background color
                ('GRID', (0, 0), (-1, -1), 1, colors.black),  # Add grid lines
                ('FONTSIZE', (0, 1), (-1, -1), 10),  # Body font size
            ]))  # End style
            elements.append(summary_table)  # Add summary table
            elements.append(Spacer(1, 0.5 * inch))  # Add spacing

            elements.append(Paragraph("Detailed Analyses", styles['Heading2']))  # Add section header for detailed analyses
            elements.append(Spacer(1, 0.2 * inch))  # Add spacing

            table_data = [['ID', 'From', 'Subject', 'Result', 'Confidence', 'Probability']]  # Table header row for detailed list

            for analysis in valid_analyses[:50]:  # Loop through first 50 analyses only
                sender = (analysis.get('sender') or '')[:20]  # Truncate sender for table display
                subject = (analysis.get('subject') or '')[:25]  # Truncate subject for table display
                confidence = analysis.get('confidence') or 0  # Get confidence value
                probability = analysis.get('probability') or 0  # Get probability value
                result = 'PHISHING' if analysis.get('is_phishing') else 'LEGITIMATE'  # Determine label for result

                table_data.append([  # Add one row to table
                    str(analysis.get('id', '')),  # ID column
                    sender,  # From column
                    subject,  # Subject column
                    result,  # Result column
                    f"{confidence:.1f}%",  # Confidence column formatted
                    f"{probability:.1f}%",  # Probability column formatted
                ])  # End row append

            analyses_table = Table(  # Create detailed analyses table
                table_data,  # Table data
                colWidths=[0.6 * inch, 1.2 * inch, 1.3 * inch, 1.3 * inch, 0.9 * inch, 0.9 * inch]  # Column widths
            )  # End table init
            analyses_table.setStyle(TableStyle([  # Apply detailed table styles
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1f2937')),  # Header background
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),  # Header text color
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),  # Center align all cells
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),  # Header bold
                ('FONTSIZE', (0, 0), (-1, 0), 9),  # Header font size
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),  # Header padding
                ('BACKGROUND', (0, 1), (-1, -1), colors.lightgrey),  # Body background
                ('GRID', (0, 0), (-1, -1), 1, colors.black),  # Grid lines
                ('FONTSIZE', (0, 1), (-1, -1), 8),  # Body font size
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),  # Alternating row colors
            ]))  # End styles
            elements.append(analyses_table)  # Add detailed analyses table to PDF

            if len(valid_analyses) > 50:  # If there are more than 50 analyses
                elements.append(Spacer(1, 0.2 * inch))  # Add spacing
                elements.append(Paragraph(f"... and {len(valid_analyses) - 50} more analyses", styles['Normal']))  # Add note about remaining
        else:  # If no valid analysis entries
            elements.append(Paragraph("No valid analysis data available.", styles['Normal']))  # Add fallback message
    else:  # If analyses is empty/None
        elements.append(Paragraph("No analysis data available.", styles['Normal']))  # Add fallback message

    doc.build(elements)  # Build the PDF document from elements
    buffer.seek(0)  # Reset buffer cursor to start for reading/downloading
    return buffer  # Return the PDF buffer
