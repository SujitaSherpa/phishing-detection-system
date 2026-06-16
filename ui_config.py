

CUSTOM_CSS = """
<style>
* { margin: 0; padding: 0; font-family: Arial, sans-serif; }
.stApp { background-color: #faf8f3; }
.block-container { max-width: 1200px; padding-top: 2rem; padding-bottom: 2rem; }

.stTabs [data-baseweb="tab-list"] { gap: 0px; border-bottom: none; }
.stTabs [data-baseweb="tab"] {
    border-radius: 0px; background-color: transparent; color: #2c3e50;
    font-weight: 600; font-size: 1rem; padding: 12px 24px;
}
.stTabs [aria-selected="true"] { color: #1e3a8a; }

.header-container {
    background: white; border-radius: 16px; padding: 40px;
    margin-bottom: 40px; box-shadow: 0 2px 8px rgba(0,0,0,0.05);
}
.main-title { font-size: 3.2rem; font-weight: 900; color: #1e3a8a; margin-bottom: 12px; }
.subtitle { font-size: 1.1rem; color: #2c3e50; margin-bottom: 20px; }

.input-section {
    background: white; border-radius: 16px; padding: 40px;
    margin-bottom: 40px; box-shadow: 0 2px 8px rgba(0,0,0,0.05);
}
.section-title { font-size: 2rem; font-weight: 800; color: #1e3a8a; margin-bottom: 30px; }
.input-label { font-size: 1rem; font-weight: 600; color: #2c3e50; margin-bottom: 12px; }

.stTextInput input, .stTextArea textarea {
    border: 2px solid #e0ddd8 !important; border-radius: 8px !important; padding: 12px !important;
    font-size: 0.95rem !important; background-color: #fefdfb !important; color: #1e3a8a !important;
}
.stTextInput input:focus, .stTextArea textarea:focus {
    border-color: #1e3a8a !important; box-shadow: 0 0 0 3px rgba(30,58,138,0.1) !important;
}

.stButton > button {
    background: #f5f1eb !important; color: #1e3a8a !important; font-weight: 700 !important;
    border: 2px solid #e0ddd8 !important; border-radius: 8px !important; padding: 14px 28px !important;
    font-size: 1rem !important; width: 100% !important; height: 48px !important;
}
.stButton > button:hover {
    background: #ede9e0 !important; border-color: #1e3a8a !important;
    transform: translateY(-2px); box-shadow: 0 4px 12px rgba(30,58,138,0.15) !important;
}

.result-container {
    background: white; border-radius: 16px; padding: 40px;
    margin-bottom: 40px; box-shadow: 0 2px 8px rgba(0,0,0,0.05);
}
.result-status {
    font-size: 2.2rem; font-weight: 900; padding: 16px 28px;
    border-radius: 12px; display: inline-block; color: white;
}
.status-phishing { background: #dc2626; }
.status-legitimate { background: #16a34a; }

h1, h2, h3, h4 { color: #1e3a8a; font-weight: 800; }
p { color: #2c3e50; line-height: 1.6; }
</style>
"""

RISK_COLORS = {
    'CRITICAL': '#dc2626',
    'HIGH': '#f97316',
    'MEDIUM': '#eab308',
    'LOW': '#22c55e',
    'MODEL': '#3b82f6',
    'SAFE': '#10b981',
    'INFO': '#6366f1'
}

def get_risk_badge_html(risk_type):
    # Generate HTML badge for risk level
    color = RISK_COLORS.get(risk_type, '#6b7280')
    return f"<div style='background: {color}; color: white; padding: 8px 12px; border-radius: 4px; text-align: center; font-weight: bold;'>{risk_type}</div>"

def get_header_html():
    # Generate header HTML
    return """
<div class="header-container">
    <div class="main-title">Phishing Email Detection</div>
    <div class="subtitle">Semi-Supervised LSTM Deep Learning Model</div>
</div>
"""
