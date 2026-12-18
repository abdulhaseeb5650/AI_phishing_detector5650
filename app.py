import streamlit as st
from analyzer import analyze_message, extract_urls
from url_checker import check_virustotal_url

st.set_page_config(page_title="PhishGuard | AI Phishing Detector", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.main {max-width: 1100px; padding-top: 2rem;}
.hero {padding: 1.4rem 1.6rem; border-radius: 18px; background: linear-gradient(120deg,#101d36,#183d57); color: white; margin-bottom: 1.2rem;}
.hero h1 {font-size: 2.25rem; margin: 0 0 .35rem 0;}
.hero p {color:#d6e4f0; margin:0;}
.small-note {color: #8290a4; font-size: .85rem;}
.result-card {padding: 1rem 1.2rem; border: 1px solid rgba(128,128,128,.25); border-radius: 14px;}
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="hero">
  <h1>🛡️ PhishGuard</h1>
  <p>AI-powered phishing message detection and security analysis</p>
</div>
""", unsafe_allow_html=True)

with st.sidebar:
    st.header("About PhishGuard")
    st.write("PhishGuard analyzes suspicious messages, identifies social-engineering signals, extracts URLs, and can check URL reputation with VirusTotal.")
    st.divider()
    st.subheader("API status")
    # Environment variables work locally; Streamlit secrets also work when deployed.
    import os
    try:
        gemini_secret = st.secrets.get("GEMINI_API_KEY", "")
        vt_secret = st.secrets.get("VIRUSTOTAL_API_KEY", "")
    except Exception:
        gemini_secret = vt_secret = ""
    gemini_ready = bool(gemini_secret or os.getenv("GEMINI_API_KEY"))
    vt_ready = bool(vt_secret or os.getenv("VIRUSTOTAL_API_KEY"))
    st.write(("🟢" if gemini_ready else "🟡") + " Gemini AI: " + ("Configured" if gemini_ready else "Not configured — heuristic mode"))
    st.write(("🟢" if vt_ready else "⚪") + " VirusTotal: " + ("Configured" if vt_ready else "Optional / not configured"))
    st.divider()
    st.caption("Educational prototype. Never click a suspicious link just to test it.")

st.subheader("Analyze a message")
st.write("Paste an email, SMS, WhatsApp message, social-media DM, or other text below.")

examples = {
    "Choose an example…": "",
    "Suspicious bank SMS": "URGENT: Your bank account has been suspended. Verify your details now at http://secure-bank-example.invalid/login or your account will be permanently blocked.",
    "Prize scam": "Congratulations! You have won PKR 500,000. Claim your prize today. Send your CNIC and bank details to receive the payment.",
    "Ordinary message": "Hi, are we still meeting at the library at 3 pm? I will bring the notes from class."
}
choice = st.selectbox("Try a sample message", list(examples.keys()))
default_text = examples[choice]
message = st.text_area(
    "Message to analyze",
    value=default_text,
    height=210,
    max_chars=12000,
    placeholder="Paste the complete message here…",
    help="Avoid pasting passwords, OTPs, bank details, or other private information."
)

col1, col2 = st.columns([1, 5])
with col1:
    analyze_clicked = st.button("🔍 Analyze message", type="primary", use_container_width=True)
with col2:
    st.caption("The app does not open links. URL reputation checks are optional and send URLs to VirusTotal if configured.")

if analyze_clicked:
    if not message.strip():
        st.warning("Please paste a message first.")
    else:
        with st.spinner("Analyzing message…"):
            result = analyze_message(message)
            urls = extract_urls(message)
            vt_results = []
            for url in urls[:3]:
                vt_results.append((url, check_virustotal_url(url)))
        st.session_state["last_result"] = result
        st.session_state["last_urls"] = urls
        st.session_state["last_vt"] = vt_results

if "last_result" in st.session_state:
    result = st.session_state["last_result"]
    urls = st.session_state.get("last_urls", [])
    vt_results = st.session_state.get("last_vt", [])
    st.divider()
    st.subheader("Analysis report")

    risk = result.get("risk_level", "Suspicious")
    score = int(result.get("risk_score", 50))
    colors = {"Low": "🟢", "Medium": "🟡", "High": "🔴", "Critical": "🚨"}
    m1, m2, m3 = st.columns(3)
    m1.metric("Risk level", f"{colors.get(risk, '🟡')} {risk}")
    m2.metric("Risk score", f"{score}/100")
    m3.metric("URLs found", len(urls))
    st.progress(max(0, min(score, 100)) / 100)

    st.markdown("#### AI assessment")
    st.write(result.get("summary", "No summary returned."))
    st.markdown("#### Suspicious indicators")
    indicators = result.get("indicators", [])
    if indicators:
        for item in indicators:
            if isinstance(item, dict):
                st.markdown(f"- **{item.get('name', 'Indicator')}** — {item.get('evidence', '')}")
            else:
                st.markdown(f"- {item}")
    else:
        st.write("No clear indicators were identified.")

    st.markdown("#### Recommended action")
    st.info(result.get("recommendation", "Verify the sender through an independent official channel."))

    if urls:
        st.markdown("#### Extracted links")
        for url, vt in vt_results:
            st.code(url, language=None)
            if vt.get("status") == "found":
                stats = vt.get("stats", {})
                bad = stats.get("malicious", 0) + stats.get("suspicious", 0)
                st.write(f"VirusTotal: **{bad}** security vendors flagged it "
                         f"(malicious: {stats.get('malicious', 0)}, suspicious: {stats.get('suspicious', 0)}).")
                st.caption("A clean report does not prove a URL is safe.")
            elif vt.get("status") == "not_found":
                st.caption("VirusTotal has no existing report for this URL.")
            elif vt.get("status") == "not_configured":
                st.caption("Add a VirusTotal API key to enable URL reputation checks.")
            else:
                st.caption("VirusTotal check unavailable: " + vt.get("message", "Unknown error"))
    else:
        st.write("No URLs were found in the message.")

    with st.expander("Technical details"):
        st.write("Analysis engine:", result.get("engine", "Unknown"))
        st.write("Confidence:", result.get("confidence", "Not provided"))
        st.write("This is an educational risk estimate, not a guarantee or a substitute for security software.")

st.divider()
st.caption("PhishGuard • University project prototype • Do not treat a 'Low risk' result as proof that a message is legitimate.")
