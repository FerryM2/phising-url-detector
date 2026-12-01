"""
Prediksi + penjelasan untuk satu URL. Tidak pernah membuka/mengunjungi URL.

CLI:
    python src/predict.py "http://paypal.com.secure-login.example.xyz/verify"
Dipakai sebagai modul:
    from predict import PhishingDetector
    det = PhishingDetector()
    print(det.analyze("https://www.wikipedia.org"))
"""
import sys
from pathlib import Path

import joblib
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from features import FEATURE_NAMES, extract_features  # noqa: E402

DEFAULT_MODEL = Path(__file__).resolve().parent.parent / "models" / "phishing_model.joblib"
MAX_LEN = 2048


class InvalidURLError(ValueError):
    pass


def validate_input(raw):
    if raw is None or not isinstance(raw, str):
        raise InvalidURLError("Input harus berupa teks URL.")
    s = raw.strip()
    if not s:
        raise InvalidURLError("URL kosong.")
    if len(s) > MAX_LEN:
        raise InvalidURLError(f"URL terlalu panjang (>{MAX_LEN} karakter).")
    if any(c.isspace() for c in s):
        raise InvalidURLError("URL tidak boleh mengandung spasi.")
    probe = s.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
    if "." not in probe and not probe.replace(".", "").isdigit():
        raise InvalidURLError("Format URL tidak valid: host/domain tidak ditemukan.")
    return s


def reasons_from_features(f):
    """Penjelasan berbasis aturan yang mudah dibaca pengguna awam."""
    r = []
    if f["has_ip_host"]:
        r.append("Alamat memakai angka IP, bukan nama domain.")
    if f["n_subdomains"] >= 3:
        r.append(f"Subdomain berlapis ({f['n_subdomains']} level) – sering dipakai menyamarkan domain asli.")
    if f["n_at"] > 0:
        r.append("Mengandung karakter '@' yang bisa menyembunyikan tujuan sebenarnya.")
    if f["n_suspicious_words"] >= 2:
        r.append(f"Memuat {f['n_suspicious_words']} kata sensitif (mis. login/verify/secure/account).")
    if f["suspicious_tld"]:
        r.append("Menggunakan TLD yang relatif sering muncul pada situs penipuan.")
    if f["is_shortener"]:
        r.append("Memakai layanan pemendek URL sehingga tujuan akhir tidak terlihat.")
    if f["url_length"] > 90:
        r.append(f"URL sangat panjang ({f['url_length']} karakter).")
    if f["host_hyphens"] >= 2:
        r.append("Nama domain mengandung banyak tanda hubung.")
    if f["has_punycode"]:
        r.append("Domain memakai punycode (xn--) yang dapat meniru huruf lain.")
    if f["brand_in_subdomain_or_path"]:
        r.append("Nama merek terkenal muncul di subdomain/path, bukan di domain utama.")
    if not f["is_https"]:
        r.append("Tidak memakai HTTPS (catatan: HTTPS saja bukan jaminan aman).")
    return r


ADVICE = {
    "Phishing": [
        "Jangan klik tautan dan jangan memasukkan kata sandi, OTP, atau data kartu.",
        "Jika tautan datang dari pesan/email, laporkan ke penyedia layanan atau tim keamanan.",
        "Buka layanan resmi dengan mengetik alamatnya sendiri atau lewat aplikasi resmi.",
        "Jika sudah terlanjur memasukkan data, segera ganti kata sandi dan aktifkan 2FA.",
    ],
    "Legitimate": [
        "Tidak ada indikasi kuat phishing dari bentuk URL, tetapi ini bukan jaminan mutlak.",
        "Tetap periksa ejaan domain dan jangan memberikan OTP/kata sandi lewat tautan dari pesan tak dikenal.",
    ],
}


class PhishingDetector:
    def __init__(self, model_path=DEFAULT_MODEL):
        bundle = joblib.load(model_path)
        self.model = bundle["model"]
        self.threshold = bundle["threshold"]
        self.label_map = bundle["label_map"]
        self.model_name = bundle["model_name"]

    def analyze(self, raw_url):
        url = validate_input(raw_url)
        feats = extract_features(url)
        X = pd.DataFrame([feats], columns=FEATURE_NAMES)
        proba = float(self.model.predict_proba(X)[0, 1])
        label = self.label_map[int(proba >= self.threshold)]
        gap = abs(proba - self.threshold)
        confidence = "tinggi" if gap > 0.3 else "sedang" if gap > 0.12 else "rendah (perlu kehati-hatian)"
        return {
            "url": url,
            "label": label,
            "phishing_probability": round(proba, 4),
            "threshold": round(self.threshold, 4),
            "confidence": confidence,
            "reasons": reasons_from_features(feats),
            "advice": ADVICE[label],
        }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit('Pemakaian: python src/predict.py "<url>"')
    det = PhishingDetector()
    try:
        res = det.analyze(sys.argv[1])
    except InvalidURLError as e:
        raise SystemExit(f"Input tidak valid: {e}")
    print(f"URL        : {res['url']}")
    print(f"Hasil      : {res['label']}  (P(phishing)={res['phishing_probability']}, "
          f"threshold={res['threshold']}, keyakinan {res['confidence']})")
    if res["reasons"]:
        print("Indikator  :")
        for x in res["reasons"]:
            print("  -", x)
    print("Saran      :")
    for x in res["advice"]:
        print("  -", x)
