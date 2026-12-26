
import streamlit as st
from analyzer import analyze

st.set_page_config(
    page_title="ScamShield AI",
    page_icon="🛡️",
    layout="wide"
)

# ---------- CUSTOM DESIGN ----------
st.markdown("""
<style>

.stApp {
    background: #eef4fa;
    color: #172b45;
}

.block-container {
    padding-top: 2rem;
    max-width: 1150px;
}

.hero {
    padding: 30px;
    border-radius: 18px;
    background: linear-gradient(120deg, #d9f0ff, #e8eaff);
    border: 1px solid #c5dff2;
    margin-bottom: 25px;
}

.hero h1 {
    color: #15345b;
    font-size: 38px;
    margin-bottom: 5px;
}

.hero p {
    color: #45627f;
    font-size: 16px;
}

.section-title {
    color: #087eaa;
    font-size: 21px;
    font-weight: 700;
    margin-top: 15px;
}

div[data-testid="stMetric"] {
    background: #ffffff;
    border: 1px solid #d6e4f0;
    padding: 18px;
    border-radius: 14px;
    box-shadow: 0 3px 12px rgba(30, 70, 110, 0.06);
}

div.stButton > button {
    background: linear-gradient(90deg, #0891b2, #2563eb);
    color: white;
    border: none;
    border-radius: 10px;
    padding: 12px 25px;
    font-weight: 700;
    width: 100%;
}

div.stButton > button:hover {
    background: #087eaa;
    color: white;
}

div[data-testid="stTextArea"] textarea {
    background-color: #ffffff;
    color: #172b45;
    border: 1px solid #cbdbea;
    border-radius: 10px;
}

div[data-testid="stFileUploader"] {
    background: #ffffff;
    padding: 15px;
    border: 1px dashed #9bbbd5;
    border-radius: 12px;
}

.result-card {
    background: #ffffff;
    border: 1px solid #d6e4f0;
    border-radius: 14px;
    padding: 22px;
    margin-top: 15px;
}

.footer {
    text-align: center;
    color: #647b94;
    padding: 25px;
    font-size: 13px;
}
</style>
""", unsafe_allow_html=True)


# ---------- HEADER ----------
st.markdown("""
<div class="hero">
    <h1>🛡️ ScamShield AI</h1>
    <p>AI-powered scam detection and digital safety assistant</p>
    <p>Analyze suspicious messages and screenshots before you trust them.</p>
</div>
""", unsafe_allow_html=True)


# ---------- LANGUAGE ----------
language = st.selectbox(
    "🌐 Choose analysis language",
    ["English", "Hindi", "Marathi"]
)

language_codes = {
    "English": "en",
    "Hindi": "hi",
    "Marathi": "mr"
}

selected_language = language_codes[language]


# ---------- INPUT SECTION ----------
st.markdown('<p class="section-title">🔍 Analyze suspicious content</p>',
            unsafe_allow_html=True)

left, right = st.columns(2, gap="large")

with left:
    st.markdown("### 💬 Message Analysis")
    message = st.text_area(
        "Paste a message, SMS, email or WhatsApp text",
        height=210,
        placeholder="Example: Your bank account will be blocked. Share your OTP immediately..."
    )

with right:
    st.markdown("### 📸 Screenshot Analysis")
    uploaded_image = st.file_uploader(
        "Upload a suspicious screenshot",
        type=["png", "jpg", "jpeg", "webp"]
    )

    if uploaded_image:
        st.image(
            uploaded_image,
            caption="Uploaded screenshot",
            use_container_width=True
        )


# ---------- ANALYZE BUTTON ----------
st.write("")

if st.button("🔎 ANALYZE NOW", use_container_width=True):

    if not message.strip() and uploaded_image is None:
        st.warning("Please enter a message or upload a screenshot.")

    else:
        image_bytes = None

        if uploaded_image is not None:
            image_bytes = uploaded_image.getvalue()

        with st.spinner("🧠 AI is analyzing the content..."):
            result = analyze(
                text=message,
                image_bytes=image_bytes,
                lang=selected_language
            )

        if result.get("error"):
            st.error(result["error"])

        else:
            st.markdown("---")
            st.markdown(
                '<p class="section-title">📊 Security Analysis Report</p>',
                unsafe_allow_html=True
            )

            verdict = result["verdict"].lower()
            score = max(0, min(100, int(result["score"])))

            # Verdict display
            if verdict == "scam":
                st.error("🚨 SCAM DETECTED — High Risk")
            elif verdict == "suspicious":
                st.warning("⚠️ SUSPICIOUS — Be Careful")
            else:
                st.success("✅ LIKELY SAFE — No major warning signs found")

            # Metrics
            col1, col2 = st.columns(2)

            with col1:
                st.metric("Risk Score", f"{score}/100")

            with col2:
                st.metric("Red Flags Found", len(result["red_flags"]))

            st.write("**Risk level**")
            st.progress(score)

            # Red flags
            st.markdown("### 🚩 Detected Red Flags")

            if result["red_flags"]:
                for flag in result["red_flags"]:
                    with st.container(border=True):
                        st.warning(flag.get("text", "Warning sign"))
                        st.write(flag.get("reason", "Potential scam indicator"))
            else:
                st.info("No major red flags were detected.")

            # Advice
            st.markdown("### 🛡️ Recommended Safety Actions")

            if result["advice"]:
                for advice in result["advice"]:
                    st.markdown(f"- {advice}")
            else:
                st.info("Always verify suspicious requests independently.")

            st.caption(
                "AI results are not guaranteed. Verify important requests "
                "through official channels before taking action."
            )


# ---------- FOOTER ----------
st.markdown("""
<div class="footer">
    🛡️ ScamShield AI | Built for a safer digital India<br>
    AI-powered assistance • Stay alert • Stay safe
</div>
""", unsafe_allow_html=True)
