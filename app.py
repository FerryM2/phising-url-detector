from datetime import datetime
from pathlib import Path
import sys

import streamlit as st

# Pastikan modul src dapat diimpor saat app.py dijalankan dari folder utama project.
ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

st.set_page_config(
    page_title="PhishGuard | AI URL Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Tema dashboard gelap.
st.markdown(
    """
    <style>
    .stApp { background: #0b1220; color: #e5e7eb; }
    [data-testid="stHeader"] { background: rgba(11,18,32,0); }
    [data-testid="stSidebar"] { background: #111b2e; }
    .block-container { max-width: 1120px; padding-top: 2.2rem; padding-bottom: 3rem; }
    .hero { padding: 1.5rem 1.7rem; border: 1px solid #263650; border-radius: 18px;
            background: linear-gradient(120deg,#14243b,#101a2c); margin-bottom: 1.2rem; }
    .eyebrow { color: #67e8f9; font-size: .78rem; letter-spacing: .16em; font-weight: 700; }
    .hero h1 { color: #f8fafc; margin: .35rem 0; font-size: 2.25rem; }
    .hero p { color: #aab8cc; margin-bottom: 0; }
    .panel { padding: 1.15rem 1.25rem; border: 1px solid #263650; border-radius: 15px;
             background: #111c2f; margin: .6rem 0; }
    .muted { color: #9caec4; font-size: .9rem; }
    .result-good { border-left: 5px solid #22c55e; }
    .result-bad { border-left: 5px solid #ef4444; }
    .result-title { font-size: 1.5rem; font-weight: 800; margin-bottom: .25rem; }
    div.stButton > button[kind="primary"] { background: #0ea5e9; border: 0; color: white;
        border-radius: 10px; font-weight: 700; min-height: 2.8rem; }
    div.stButton > button[kind="primary"]:hover { background: #0284c7; }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def load_detector():
    from predict import PhishingDetector
    return PhishingDetector()


if "history" not in st.session_state:
    st.session_state.history = []

st.markdown(
    """
    <div class="hero">
      <div class="eyebrow">CYBERSECURITY • MACHINE LEARNING</div>
      <h1>🛡️ PhishGuard</h1>
      <p>Deteksi indikasi phishing dari pola teks URL menggunakan model Machine Learning.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

left, right = st.columns([1.65, 1], gap="large")
with left:
    st.markdown("### URL Scanner")
    st.markdown('<p class="muted">Masukkan alamat URL yang ingin dianalisis. Aplikasi hanya memeriksa teks URL dan tidak membuka situs tersebut.</p>', unsafe_allow_html=True)
    with st.form("scan_form", clear_on_submit=False):
        url_input = st.text_input(
            "Alamat URL",
            placeholder="Contoh: https://contoh.com/login",
            label_visibility="collapsed",
        )
        submitted = st.form_submit_button("🔍  Scan URL", type="primary", use_container_width=True)

with right:
    st.markdown("### Model Information")
    st.markdown(
        """
        <div class="panel">
          <div class="muted">MODEL</div><b>HistGradientBoosting</b><br><br>
          <div class="muted">ANALYSIS</div><b>34 fitur leksikal URL</b><br><br>
          <div class="muted">PRIVACY</div><b>Tidak mengunjungi URL</b>
        </div>
        """,
        unsafe_allow_html=True,
    )

if submitted:
    if not url_input.strip():
        st.warning("Masukkan URL terlebih dahulu.")
    else:
        try:
            with st.spinner("Sedang menganalisis pola URL..."):
                detector = load_detector()
                result = detector.analyze(url_input)

            st.session_state.last_result = result
            st.session_state.history.insert(
                0,
                {
                    "time": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
                    "url": result["url"],
                    "label": result["label"],
                    "probability": result["phishing_probability"],
                },
            )
            st.session_state.history = st.session_state.history[:20]
        except ImportError as exc:
            st.error(f"Modul prediksi tidak dapat diimpor: {exc}. Pastikan src/predict.py dan src/features.py tersedia.")
        except FileNotFoundError:
            st.error("Model belum ditemukan. Pastikan models/phishing_model.joblib ada di folder utama project.")
        except ValueError as exc:
            st.error(f"Input tidak valid: {exc}")
        except Exception as exc:
            st.error(f"Terjadi kesalahan saat analisis: {exc}")

result = st.session_state.get("last_result")
if result:
    st.markdown("---")
    st.markdown("### Hasil Analisis")
    is_phishing = result["label"] == "Phishing"
    css_class = "result-bad" if is_phishing else "result-good"
    icon = "🚨" if is_phishing else "✅"
    color = "#f87171" if is_phishing else "#4ade80"
    st.markdown(
        f'<div class="panel {css_class}"><div class="result-title" style="color:{color}">{icon} {result["label"]}</div>'
        f'<div class="muted">URL yang dianalisis</div><div style="overflow-wrap:anywhere">{result["url"]}</div></div>',
        unsafe_allow_html=True,
    )

    probability = float(result["phishing_probability"])
    threshold = float(result["threshold"])
    m1, m2, m3 = st.columns(3)
    m1.metric("Probabilitas phishing", f"{probability * 100:.2f}%")
    m2.metric("Ambang keputusan", f"{threshold * 100:.2f}%")
    m3.metric("Tingkat keyakinan", result["confidence"].capitalize())
    st.progress(max(0.0, min(1.0, probability)), text="Skor probabilitas phishing")

    c1, c2 = st.columns(2, gap="large")
    with c1:
        st.markdown("#### 🔎 Indikator URL")
        if result["reasons"]:
            for reason in result["reasons"]:
                st.markdown(f"- {reason}")
        else:
            st.info("Tidak ada indikator mencurigakan yang terdeteksi dari fitur URL.")
    with c2:
        st.markdown("#### 🧭 Rekomendasi keamanan")
        for advice in result["advice"]:
            st.markdown(f"- {advice}")

    st.caption("Catatan: hasil ini merupakan indikasi berdasarkan pola teks URL, bukan jaminan bahwa situs aman atau berbahaya.")

st.markdown("---")
st.markdown("### Riwayat Scan")
if st.session_state.history:
    st.dataframe(st.session_state.history, use_container_width=True, hide_index=True)
    if st.button("Hapus riwayat", type="secondary"):
        st.session_state.history = []
        st.session_state.pop("last_result", None)
        st.rerun()
else:
    st.info("Belum ada URL yang diperiksa pada sesi ini.")

st.markdown(
    '<p class="muted" style="text-align:center;margin-top:2rem">PhishGuard • Analisis berbasis teks URL • Jangan memasukkan kata sandi atau OTP ke tautan yang tidak dikenal.</p>',
    unsafe_allow_html=True,
)
