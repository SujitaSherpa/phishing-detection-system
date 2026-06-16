import streamlit as st
try:
    from src.ui_config import RISK_COLORS, get_risk_badge_html
except ImportError:
    from ui_config import RISK_COLORS, get_risk_badge_html


def display_header():
    st.markdown("""
<div class="header-container">
    <div class="main-title">Phishing Email Detection</div>
    <div class="subtitle">Hybrid Semi-Supervised LSTM Deep Learning Model</div>
</div>
""", unsafe_allow_html=True)


def display_navigation():
    st.markdown("## Navigation")
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        if st.button("Analyze", key="btn_analyze", use_container_width=True):
            st.session_state.current_page = "analyze"
    
    with col2:
        if st.button("Upload EML", key="btn_upload", use_container_width=True):
            st.session_state.current_page = "upload"
    
    with col3:
        if st.button("Mail Server", key="btn_mail", use_container_width=True):
            st.session_state.current_page = "mail_server"
    
    with col4:
        if st.button("History", key="btn_history", use_container_width=True):
            st.session_state.current_page = "history"

    col5, col6, col7, col8 = st.columns(4)

    with col5:
        if st.button("Database", key="btn_database", use_container_width=True):
            st.session_state.current_page = "database_analytics"
    
    with col6:
        if st.button("Learn More", key="btn_learn", use_container_width=True):
            st.session_state.current_page = "learn"
    
    with col7:
        if st.button("Model Info", key="btn_model", use_container_width=True):
            st.session_state.current_page = "model_info"
    
    with col8:
        st.empty()

    st.markdown("")


def display_result(result):
    recommendation = result.get("recommendation", "ALLOW")

    st.markdown("<div class='result-container'>", unsafe_allow_html=True)

    if recommendation == "BLOCK":
        st.markdown(
            "<span class='result-status status-phishing'>PHISHING DETECTED</span>",
            unsafe_allow_html=True
        )
    elif recommendation == "REVIEW":
        st.markdown(
            "<span class='result-status' style='background:#f59e0b;'>SUSPICIOUS - REVIEW</span>",
            unsafe_allow_html=True
        )
    else:
        st.markdown(
            "<span class='result-status status-legitimate'>SAFE</span>",
            unsafe_allow_html=True
        )

    col1, col2, col3 = st.columns(3)
    col1.metric("Model Score", f"{result.get('model_probability', 0) * 100:.2f}%")
    col2.metric("Decision Confidence", f"{result.get('confidence', 0) * 100:.2f}%")
    col3.metric("System Decision", recommendation)

    st.markdown(f"**Decision:** {result.get('decision_reason', 'N/A')}")

    if result.get("simple_reason"):
        st.info(result["simple_reason"])

    st.markdown("</div>", unsafe_allow_html=True)

    display_model_analysis(result)
    display_hard_indicators(result)
    display_virustotal_analysis(result)
    display_explanation(result)
    display_risk_summary(result)


def display_model_analysis(result):
    model_analysis = result.get("model_analysis", [])
    if model_analysis:
        st.markdown("<div class='result-container'>", unsafe_allow_html=True)
        st.markdown("### Model Analysis (LSTM)")

        for analysis in model_analysis:
            with st.expander(f"{analysis['aspect']}"):
                st.write(f"**Finding:** {analysis['finding']}")
                st.write(f"**Interpretation:** {analysis['interpretation']}")

        st.markdown("</div>", unsafe_allow_html=True)


def display_hard_indicators(result):
    indicators = result.get("hard_indicators", [])
    if indicators:
        st.markdown("<div class='result-container'>", unsafe_allow_html=True)
        st.markdown("### Technical Indicators")

        for indicator in indicators:
            st.error(f"**{indicator['description']}**")
            if "details" in indicator and indicator["details"]:
                st.write(f"Details: {', '.join(str(d) for d in indicator['details'][:3])}")

        st.markdown("</div>", unsafe_allow_html=True)


def display_virustotal_analysis(result):
    vt = result.get("virustotal_analysis", {})

    if vt.get("urls_scanned", 0) > 0:
        st.markdown("<div class='result-container'>", unsafe_allow_html=True)
        st.markdown("### VirusTotal URL Scan Results")

        st.write(f"**URLs Found:** {vt.get('urls_found', 0)}")
        st.write(f"**URLs Scanned:** {vt.get('urls_scanned', 0)}")
        st.write(f"**Malicious:** {vt.get('malicious_count', 0)}")
        st.write(f"**Suspicious:** {vt.get('suspicious_count', 0)}")

        for vt_result in vt.get("results", []):
            if vt_result.get("status") == "success":
                col1, col2, col3, col4 = st.columns(4)
                col1.write(f"**URL:** {vt_result['url'][:30]}...")
                col2.write(f"**Malicious:** {vt_result['malicious']}")
                col3.write(f"**Suspicious:** {vt_result['suspicious']}")
                col4.write(f"**Threat:** {vt_result['threat_level']}")
            elif vt_result.get("status") != "unavailable":
                st.warning(f"Error scanning {vt_result.get('url', 'URL')}")

        st.markdown("</div>", unsafe_allow_html=True)


def display_explanation(result):
    st.markdown("<div class='result-container'>", unsafe_allow_html=True)
    st.markdown("### Why This Prediction?")

    reasons = result.get("explanation", [])
    if reasons:
        for reason in reasons:
            col1, col2 = st.columns([0.15, 0.85])

            with col1:
                color = RISK_COLORS.get(reason["type"], "#6b7280")
                st.markdown(
                    f"<div style='background: {color}; color: white; padding: 8px 12px; border-radius: 4px; text-align: center; font-weight: bold;'>{reason['type']}</div>",
                    unsafe_allow_html=True
                )

            with col2:
                st.write(f"**{reason['reason']}**")
                st.caption(f"Source: {reason['source']}")
                if reason.get("details"):
                    st.info(reason["details"])
    else:
        st.info("No explanation available.")

    st.markdown("</div>", unsafe_allow_html=True)


def display_risk_summary(result):
    st.markdown("<div class='result-container'>", unsafe_allow_html=True)
    st.markdown("### Risk Summary")

    risk = result.get("risk_counts", {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0})

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("CRITICAL", risk.get("CRITICAL", 0))
    col2.metric("HIGH", risk.get("HIGH", 0))
    col3.metric("MEDIUM", risk.get("MEDIUM", 0))
    col4.metric("LOW", risk.get("LOW", 0))

    st.markdown("</div>", unsafe_allow_html=True)


def display_email_statistics(text):
    import re

    stats = {
        "length": len(text),
        "word_count": len(text.split()),
        "urls": len(re.findall(r"http[s]?://\S+", text)),
        "urgency_words": sum(text.lower().count(w) for w in ["urgent", "immediately", "asap"]),
        "exclamation_marks": text.count("!"),
    }

    with st.expander("Email Statistics"):
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Length", f"{stats['length']} chars")
        c2.metric("Words", f"{stats['word_count']}")
        c3.metric("URLs", f"{stats['urls']}")
        c4.metric("Urgency", f"{stats['urgency_words']}")
        c5.metric("Exclamation", f"{stats['exclamation_marks']}")

    return stats