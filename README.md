# Phishing Email Analyzer (v2)

Web app untuk menganalisa file `.eml` yang dicurigai phishing, dengan
integrasi ke beberapa layanan threat intelligence open-source/gratis,
scan statis attachment, riwayat analisa, dan export laporan.

## Fitur

**Parsing & Header Analysis**
- Parsing header, body, dan attachment dari file `.eml`
- Validasi hasil SPF / DKIM / DMARC (dari header `Authentication-Results`)
- Deteksi mismatch From / Reply-To / Return-Path
- Analisa Received chain (jumlah hop, dugaan originating IP)

**IOC & Threat Intelligence**
- Ekstraksi IOC otomatis: URL, IP, domain, email (termasuk URL yang di-defang seperti `hxxp://` atau `[.]`)
- Integrasi: **VirusTotal**, **AbuseIPDB**, **URLhaus** (abuse.ch, gratis tanpa key), **EmailRep.io**
- **Caching** hasil query IOC di database (default TTL 24 jam) — IOC yang sama tidak di-query ulang, hemat quota API
- **Rate limiting** otomatis untuk VirusTotal (default 2 request/menit, bisa diatur)

**Analisa Attachment**
- **YARA** — scan pattern mencurigakan (macro auto-exec, PowerShell encoded command, embedded PE/executable, double extension, JS obfuscation). Ruleset ada di `rules/phishing_rules.yar`, silakan tambah rule sendiri.
- **oletools** — deteksi macro VBA berbahaya di file Office (.doc/.docm/.xls/.xlsm/.ppt/.rtf, dst)
- Hash attachment (MD5/SHA1/SHA256) otomatis dicek reputasinya ke VirusTotal

**Akun & Riwayat**
- Autentikasi user (register/login) dengan Flask-Login
- Riwayat analisa tersimpan per user di database (SQLite by default)
- Export laporan ke **PDF** dan **JSON**

**Scoring**
- Risk score otomatis (0–100) dengan verdict, menggabungkan semua sinyal di atas (header, IOC, YARA, oletools)

**Privasi**
- File `.eml` mentah **tidak pernah disimpan** — cuma dipakai sementara saat proses, lalu dihapus
- Raw bytes attachment juga di-strip sebelum hasil analisa disimpan ke database/JSON

## Instalasi

```bash
cd phishing-analyzer
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

> Catatan: `yara-python` dan `oletools` kadang butuh build tools di sistem
> (misal `gcc`, `python3-dev`) tergantung OS. Kalau instalasi gagal di
> paket ini, install dulu build-essential/python3-dev via package
> manager OS kamu, lalu ulangi `pip install`.

## Konfigurasi

1. Copy `.env.example` jadi `.env`
2. Isi API key:
   - **VirusTotal**: https://www.virustotal.com/gui/join-us (free tier ~4 req/menit)
   - **AbuseIPDB**: https://www.abuseipdb.com/register
   - **EmailRep.io**: opsional, https://emailrep.io/ (tanpa key tetap jalan, limit lebih rendah)
   - **URLhaus**: tidak butuh API key

```bash
cp .env.example .env
nano .env
```

Variabel tambahan di `.env` yang bisa diatur:

| Variabel | Default | Keterangan |
|---|---|---|
| `IOC_CACHE_TTL_HOURS` | `24` | Berapa lama hasil query IOC di-cache sebelum di-query ulang |
| `VT_RATE_LIMIT_PER_MINUTE` | `2` | Batas request/menit ke VirusTotal (konservatif dari limit resmi 4/menit) |
| `DATABASE_URL` | SQLite lokal | Isi kalau mau pakai PostgreSQL/MySQL, dsb |
| `SANDBOX_ENABLED` | `False` | Aktifkan integrasi sandbox dinamis (lihat `docs/sandbox_integration.md`) |

## Menjalankan

```bash
python app.py
```

Buka `http://localhost:5000` → **daftar akun** dulu (register) → login → upload file `.eml`.

## Struktur Project

```
phishing-analyzer/
├── app.py                        # Entry point Flask (routes: auth, analyze, history, export)
├── models.py                     # SQLAlchemy models: User, AnalysisHistory, IOCCache
├── analyzer/
│   ├── eml_processor.py          # Parsing .eml (+ raw bytes attachment untuk scanning)
│   ├── header_analysis.py        # SPF/DKIM/DMARC, mismatch, received chain
│   ├── ioc_extractor.py          # Extract URL/IP/domain/email (handle defanged URL)
│   ├── yara_scanner.py           # Scan attachment dengan ruleset YARA
│   ├── oletools_scanner.py       # Deteksi macro VBA berbahaya
│   ├── cache.py                  # Caching hasil query IOC
│   ├── rate_limiter.py           # Rate limit request ke VirusTotal
│   ├── report_builder.py         # Susun hasil akhir + strip raw bytes sebelum simpan
│   ├── pdf_export.py             # Generate laporan PDF (reportlab)
│   ├── scoring.py                # Agregasi risk score
│   └── integrations/
│       ├── virustotal.py
│       ├── abuseipdb.py
│       ├── urlhaus.py
│       ├── emailrep.py
│       └── sandbox.py            # Connector CAPEv2/Cuckoo (opsional, lihat docs/)
├── rules/phishing_rules.yar      # Ruleset YARA dasar
├── docs/sandbox_integration.md   # Panduan setup sandbox dinamis terpisah
├── templates/                    # index, login, register, history, result
├── static/style.css
└── requirements.txt
```

## Pengembangan Selanjutnya (Ide)

- Job queue (Celery/RQ) untuk submit attachment mencurigakan ke sandbox secara async
- Integrasi **MISP** untuk simpan & korelasi IOC antar email yang dianalisa
- Multi-user role (admin vs analyst), audit log
- Bulk upload (analisa banyak .eml sekaligus)

## Catatan

- Free tier VirusTotal dibatasi ~4 request/menit — app ini sudah otomatis
  membatasi ke 2 request/menit by default (`VT_RATE_LIMIT_PER_MINUTE` di
  `.env`) supaya ada buffer aman. Untuk email dengan banyak URL/IP,
  proses analisa akan terasa lebih lambat karena delay ini — itu wajar.
- File upload (`.eml`) dihapus otomatis setelah dianalisa, tidak pernah
  disimpan permanen. Yang disimpan ke database cuma **hasil analisa**
  (JSON: header, IOC, skor, dst) — bukan file mentahnya, dan bukan juga
  raw bytes attachment.
- Sandbox dinamis (CAPEv2/Cuckoo) butuh infrastruktur terpisah di luar
  app ini — lihat `docs/sandbox_integration.md` untuk panduan lengkap.
