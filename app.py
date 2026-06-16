import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Load environment variables from .env
from dotenv import load_dotenv
load_dotenv()

# Streamlit UI
import streamlit as st

from src.predict import PhishingDetector
from src.ui_config import CUSTOM_CSS
from src.ui_components import display_header, display_navigation
from src.page_components import (
    page_analyze,
    page_upload,
    page_mail_server,
    page_history,
    page_learn,
    page_model_info,
    page_database_analytics,
)

#  Streamlit Page Settings 
st.set_page_config(
    page_title="Phishing Email Detection",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# Apply custom CSS styling
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# Load VirusTotal API key from environment
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")


# Load Detector (cached)
@st.cache_resource
def load_model_components():
    # Create detector once and reuse (faster)
    detector = PhishingDetector("models", virustotal_api_key=VT_API_KEY)
    return detector


# Session State Init
# Store history of analyses
if "history" not in st.session_state:
    st.session_state.history = []

# Store detector (ML model) so it's loaded only once
if "detector" not in st.session_state:
    with st.spinner("Loading ML model..."):
        st.session_state.detector = load_model_components()

# Default page shown on first load
if "current_page" not in st.session_state:
    st.session_state.current_page = "analyze"

# Shortcut reference to detector
detector = st.session_state.detector


# Render UI
display_header()
display_navigation()

# Page Routing
# If user clicks "Analyze"
if st.session_state.current_page == "analyze":
    page_analyze(detector)

# If user clicks "Upload EML"
elif st.session_state.current_page == "upload":
    page_upload(detector)

# If user clicks "Mail Server"
elif st.session_state.current_page == "mail_server":
    page_mail_server(detector)

# If user clicks "History"
elif st.session_state.current_page == "history":
    page_history()

# If user clicks "Database"
elif st.session_state.current_page == "database_analytics":
    page_database_analytics(detector)

# If user clicks "Learn More"
elif st.session_state.current_page == "learn":
    page_learn()

# If user clicks "Model Info"
elif st.session_state.current_page == "model_info":
    page_model_info()
    