# Deteksi Phishing Berbasis URL (Project Keamanan Data)

Model machine learning yang menerima **satu URL** dan memberi label *Phishing* / *Legitimate*,
probabilitas, indikator penjelas, dan saran tindakan. Tidak ada URL yang dikunjungi:
semua fitur dihitung dari teks URL saja.

- Dataset: Phishing URL Dataset (Mendeley Data, DOI 10.17632/vfszbj9b36.1, CC BY 4.0)
- Ancaman: phishing → ancaman terhadap **kerahasiaan** data (kredensial/OTP/data kartu)
- Model kandidat: Logistic Regression, Random Forest, HistGradientBoosting (dipilih di data validasi)

## Struktur
```
src/features.py       ekstraksi 34 fitur leksikal dari URL
src/train.py          cleaning, EDA, split berbasis domain, training, evaluasi, simpan model
src/predict.py        kelas PhishingDetector + CLI (prediksi, alasan, saran, validasi input)
tests/test_functional.py   12 contoh valid + 6 input tidak valid -> reports/functional_test_results.csv
models/               hasil training (phishing_model.joblib)
reports/              results.json, figures/, tabel kesalahan, importance
data/                 taruh CSV dataset di sini (tidak ikut di repo)
```

## Cara menjalankan
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 1) unduh CSV dari https://data.mendeley.com/datasets/vfszbj9b36/1 ke folder data/
# 2) latih model (uji cepat dulu: tambahkan --max-rows 50000)
python src/train.py --data data/<nama_file>.csv
#    kolom URL/label dideteksi otomatis; jika gagal:
#    python src/train.py --data data/x.csv --url-col url --label-col type --positive-label phishing

# 3) coba prediksi
python src/predict.py "http://paypal.com.secure-login.verify-account.xyz/webscr?cmd=_login"

# 4) uji fungsi aplikasi (tabel untuk laporan)
python tests/test_functional.py
```
Semua angka evaluasi tersimpan di `reports/results.json`; gambar di `reports/figures/`.

## Keputusan desain penting
1. **Hanya fitur leksikal URL** agar fitur saat training = fitur saat aplikasi dipakai.
2. **Split 70/15/15 berbasis domain** (GroupShuffleSplit) supaya URL dari domain yang sama tidak
   muncul di train dan uji (mencegah kebocoran akibat URL yang sangat mirip).
3. **Deduplikasi + buang URL berlabel ganda** sebelum split.
4. **Scaler, class weight, dan threshold** hanya disesuaikan dengan data latih/validasi; data uji dipakai sekali.
5. **Uji ketahanan** (`robustness_host_only_test`): URL dipotong menjadi skema+host untuk melihat
   apakah model terlalu bergantung pada keberadaan path (risiko bias sumber data).

## Sumber kode & penggunaan AI
Kode ditulis dengan bantuan asisten AI (Claude, Anthropic) lalu dijalankan, diperiksa, dan dipahami
oleh penulis. Ide fitur leksikal URL mengacu pada literatur deteksi phishing berbasis URL
(mis. Hannousse & Yahiouche, 2021, *Eng. Appl. Artif. Intell.* 104:104347).
