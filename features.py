"""
Ekstraksi fitur leksikal dari string URL.

Prinsip desain: semua fitur dihitung HANYA dari teks URL (tanpa membuka
situs, tanpa query WHOIS/DNS). Alasannya:
  1. Input aplikasi adalah URL, jadi fitur training harus sama dengan fitur
     yang bisa dihitung saat prediksi (konsisten training-serving).
  2. Aman: tidak ada koneksi ke situs yang mungkin berbahaya.
"""
import math
import re
from collections import Counter
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "update", "secure", "account", "bank",
    "confirm", "password", "paypal", "webscr", "ebay", "billing", "wallet",
    "free", "bonus", "support", "alert", "suspend",
]
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at",
}
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "country", "gq", "ml", "tk", "cf", "ga", "work",
    "zip", "link", "icu", "monster", "buzz",
}
BRANDS = ("paypal", "apple", "google", "microsoft", "amazon", "facebook", "bank")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def normalize_url(raw) -> str:
    """Tambah skema jika tidak ada supaya urlparse membaca host dengan benar."""
    raw = str(raw).strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "http://" + raw
    return raw


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def get_host(raw) -> str:
    try:
        return (urlparse(normalize_url(raw)).hostname or "").lower()
    except ValueError:
        return ""


def extract_features(raw) -> dict:
    url = normalize_url(raw)
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        path = p.path or ""
        query = p.query or ""
        scheme = p.scheme
        try:
            has_port = int(p.port is not None)
        except ValueError:
            has_port = 1
    except ValueError:
        host, path, query, scheme, has_port = "", "", "", "", 0

    parts = host.split(".") if host else []
    tld = parts[-1] if len(parts) > 1 else ""
    is_ip = int(bool(IP_RE.match(host)))
    n_sub = max(len(parts) - 2, 0) if not is_ip else 0
    low = url.lower()
    n = max(len(url), 1)

    letters = sum(ch.isalpha() for ch in url)
    digits = sum(ch.isdigit() for ch in url)
    sub_part = ".".join(parts[:-2]) if len(parts) > 2 else ""

    return {
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "n_dots": url.count("."),
        "n_hyphens": url.count("-"),
        "n_underscores": url.count("_"),
        "n_slashes": url.count("/"),
        "n_at": url.count("@"),
        "n_question": url.count("?"),
        "n_equal": url.count("="),
        "n_ampersand": url.count("&"),
        "n_percent": url.count("%"),
        "n_digits": digits,
        "digit_ratio": digits / n,
        "letter_ratio": letters / n,
        "host_digit_ratio": (sum(c.isdigit() for c in host) / len(host)) if host else 0.0,
        "host_hyphens": host.count("-"),
        "n_subdomains": n_sub,
        "has_ip_host": is_ip,
        "is_https": int(scheme == "https"),
        "has_port": has_port,
        "tld_length": len(tld),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "is_shortener": int(host in SHORTENERS),
        "n_suspicious_words": sum(w in low for w in SUSPICIOUS_WORDS),
        "has_double_slash_in_path": int("//" in path),
        "has_percent_encoding": int(bool(re.search(r"%[0-9a-fA-F]{2}", url))),
        "url_entropy": shannon_entropy(url),
        "host_entropy": shannon_entropy(host),
        "path_depth": len([s for s in path.split("/") if s]),
        "longest_host_token": max((len(t) for t in re.split(r"[.\-]", host) if t), default=0),
        "has_punycode": int("xn--" in host),
        "brand_in_subdomain_or_path": int(
            any(b in sub_part or b in path.lower() for b in BRANDS)
        ),
    }


FEATURE_NAMES = list(extract_features("http://example.com").keys())
