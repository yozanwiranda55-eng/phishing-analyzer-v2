"""
app.py
Web app Flask untuk analisa email phishing dari file .eml.

v2: tambah auth (login/register), riwayat analisa (database), YARA scan,
oletools macro scan, caching IOC, rate limiting VirusTotal, export PDF/JSON.

Jalankan: python app.py
Lalu buka: http://localhost:5000
"""

import os
import uuid
from datetime import datetime

from dotenv import load_dotenv
from flask import (
    Flask, render_template, request, redirect, url_for, flash, send_file, abort
)
from flask_login import (
    LoginManager, login_user, logout_user, login_required, current_user
)

from models import db, User, AnalysisHistory
from analyzer.eml_processor import parse_eml
from analyzer.header_analysis import run_header_analysis
from analyzer.ioc_extractor import extract_all_iocs
from analyzer.scoring import compute_risk_score
from analyzer.report_builder import build_full_result, strip_raw_bytes
from analyzer.integrations import virustotal, abuseipdb, urlhaus, emailrep
from analyzer.cache import cached_call
from analyzer import yara_scanner, oletools_scanner
from analyzer.pdf_export import generate_pdf_report

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-secret-key")

BASE_DIR = os.path.dirname(__file__)
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
EXPORT_FOLDER = os.path.join(BASE_DIR, "exports")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(EXPORT_FOLDER, exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)

ALLOWED_EXTENSIONS = {"eml"}

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
EMAILREP_API_KEY = os.getenv("EMAILREP_API_KEY", "")
IOC_CACHE_TTL_HOURS = int(os.getenv("IOC_CACHE_TTL_HOURS", "24"))

# Batas jumlah IOC yang dicek ke API eksternal per email (biar tidak boros quota)
MAX_IOC_PER_TYPE = 10

# --- Database & Auth setup ---
# os.getenv(key, default) cuma pakai default kalau variabelnya TIDAK ADA di .env,
# bukan kalau isinya kosong (misal "DATABASE_URL=" tanpa nilai). Makanya pakai
# `or` supaya string kosong juga fallback ke default SQLite.
DEFAULT_DB_PATH = f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'app.db')}"
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL") or DEFAULT_DB_PATH
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db.init_app(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Silakan login terlebih dahulu."


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


with app.app_context():
    db.create_all()


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def extract_sender_emails(from_list) -> list:
    """mail-parser mengembalikan from_ sebagai list of tuples (name, email)."""
    emails = []
    if not from_list:
        return emails
    for item in from_list:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            emails.append(item[1])
        elif isinstance(item, str):
            emails.append(item)
    return emails


def enrich_iocs(iocs: dict, sender_emails: list, attachments: list) -> dict:
    """
    Query semua IOC yang diekstrak ke VirusTotal, AbuseIPDB, URLhaus, EmailRep.
    Setiap query dilewatkan cached_call() supaya IOC yang sama tidak
    di-query berulang (hemat quota API).
    """
    results = {
        "vt_urls": [], "vt_ips": [], "vt_domains": [], "vt_hashes": [],
        "abuseipdb_ips": [], "urlhaus_urls": [], "emailrep_senders": [],
    }

    urls = iocs.get("urls", [])[:MAX_IOC_PER_TYPE]
    ips = iocs.get("ips", [])[:MAX_IOC_PER_TYPE]
    domains = iocs.get("domains", [])[:MAX_IOC_PER_TYPE]

    for url in urls:
        if VT_API_KEY:
            results["vt_urls"].append(
                cached_call("virustotal", "url", url,
                            lambda u=url: virustotal.check_url(VT_API_KEY, u),
                            IOC_CACHE_TTL_HOURS)
            )
        results["urlhaus_urls"].append(
            cached_call("urlhaus", "url", url,
                        lambda u=url: urlhaus.check_url(u), IOC_CACHE_TTL_HOURS)
        )

    for ip in ips:
        if VT_API_KEY:
            results["vt_ips"].append(
                cached_call("virustotal", "ip", ip,
                            lambda i=ip: virustotal.check_ip(VT_API_KEY, i),
                            IOC_CACHE_TTL_HOURS)
            )
        if ABUSEIPDB_API_KEY:
            results["abuseipdb_ips"].append(
                cached_call("abuseipdb", "ip", ip,
                            lambda i=ip: abuseipdb.check_ip(ABUSEIPDB_API_KEY, i),
                            IOC_CACHE_TTL_HOURS)
            )

    for domain in domains:
        if VT_API_KEY:
            results["vt_domains"].append(
                cached_call("virustotal", "domain", domain,
                            lambda d=domain: virustotal.check_domain(VT_API_KEY, d),
                            IOC_CACHE_TTL_HOURS)
            )

    # Hash attachment -> cek reputasi file di VirusTotal
    if VT_API_KEY:
        for att in attachments:
            sha256 = att.get("sha256")
            if sha256:
                results["vt_hashes"].append(
                    cached_call("virustotal", "hash", sha256,
                                lambda h=sha256: virustotal.check_file_hash(VT_API_KEY, h),
                                IOC_CACHE_TTL_HOURS)
                )

    for sender in sender_emails[:MAX_IOC_PER_TYPE]:
        results["emailrep_senders"].append(
            cached_call("emailrep", "email", sender,
                        lambda s=sender: emailrep.check_email(s, EMAILREP_API_KEY),
                        IOC_CACHE_TTL_HOURS)
        )

    return results


# ---------------- Auth routes ----------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username dan password wajib diisi.")
            return redirect(url_for("register"))

        if User.query.filter_by(username=username).first():
            flash("Username sudah dipakai.")
            return redirect(url_for("register"))

        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        login_user(user)
        return redirect(url_for("index"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            next_page = request.args.get("next")
            return redirect(next_page or url_for("index"))

        flash("Username atau password salah.")
        return redirect(url_for("login"))

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


# ---------------- Core routes ----------------

@app.route("/", methods=["GET"])
@login_required
def index():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
@login_required
def analyze():
    if "eml_file" not in request.files:
        flash("Tidak ada file yang diupload.")
        return redirect(url_for("index"))

    file = request.files["eml_file"]
    if file.filename == "":
        flash("Pilih file .eml terlebih dahulu.")
        return redirect(url_for("index"))

    if not allowed_file(file.filename):
        flash("File harus berformat .eml")
        return redirect(url_for("index"))

    temp_name = f"{uuid.uuid4().hex}.eml"
    temp_path = os.path.join(UPLOAD_FOLDER, temp_name)
    file.save(temp_path)

    try:
        parsed = parse_eml(temp_path)

        header_result = run_header_analysis(parsed)
        iocs = extract_all_iocs(parsed)
        sender_emails = extract_sender_emails(parsed.get("from"))

        enrichment = enrich_iocs(iocs, sender_emails, parsed.get("attachments", []))

        # Scan attachment: YARA + oletools (pakai raw bytes, sebelum di-strip)
        yara_results = yara_scanner.scan_attachments(parsed.get("attachments", []))
        oletools_results = oletools_scanner.scan_attachments(parsed.get("attachments", []))

        risk = compute_risk_score(header_result, enrichment, yara_results, oletools_results)

        analyzed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        full_result = build_full_result(
            file.filename, analyzed_at, parsed, header_result, iocs,
            enrichment, risk, yara_results, oletools_results,
        )

        # Simpan ke history (raw bytes attachment sudah di-strip di build_full_result)
        history = AnalysisHistory(
            user_id=current_user.id,
            filename=file.filename,
            risk_score=risk["score"],
            verdict=risk["verdict"],
            result_json=AnalysisHistory.set_result(full_result),
        )
        db.session.add(history)
        db.session.commit()

        return redirect(url_for("view_history_detail", history_id=history.id))

    except Exception as e:
        flash(f"Gagal menganalisa file: {e}")
        return redirect(url_for("index"))
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


# ---------------- History routes ----------------

@app.route("/history")
@login_required
def view_history_list():
    histories = (
        AnalysisHistory.query
        .filter_by(user_id=current_user.id)
        .order_by(AnalysisHistory.analyzed_at.desc())
        .all()
    )
    return render_template("history.html", histories=histories)


@app.route("/history/<int:history_id>")
@login_required
def view_history_detail(history_id):
    history = db.session.get(AnalysisHistory, history_id)
    if history is None or history.user_id != current_user.id:
        abort(404)

    result = history.get_result()
    missing_keys = []
    if not VT_API_KEY:
        missing_keys.append("VirusTotal")
    if not ABUSEIPDB_API_KEY:
        missing_keys.append("AbuseIPDB")

    return render_template(
        "result.html",
        history_id=history.id,
        filename=result["filename"],
        analyzed_at=result["analyzed_at"],
        parsed=result["parsed"],
        header_result=result["header_result"],
        iocs=result["iocs"],
        enrichment=result["enrichment"],
        risk=result["risk"],
        yara_results=result.get("yara_results", {}),
        oletools_results=result.get("oletools_results", {}),
        missing_keys=missing_keys,
    )


@app.route("/history/<int:history_id>/export/json")
@login_required
def export_json(history_id):
    history = db.session.get(AnalysisHistory, history_id)
    if history is None or history.user_id != current_user.id:
        abort(404)

    export_path = os.path.join(EXPORT_FOLDER, f"analysis_{history_id}.json")
    with open(export_path, "w", encoding="utf-8") as f:
        f.write(history.result_json)

    return send_file(export_path, as_attachment=True,
                      download_name=f"analisa_{history.filename}.json")


@app.route("/history/<int:history_id>/export/pdf")
@login_required
def export_pdf(history_id):
    history = db.session.get(AnalysisHistory, history_id)
    if history is None or history.user_id != current_user.id:
        abort(404)

    result = history.get_result()
    export_path = os.path.join(EXPORT_FOLDER, f"analysis_{history_id}.pdf")
    generate_pdf_report(result, export_path)

    return send_file(export_path, as_attachment=True,
                      download_name=f"analisa_{history.filename}.pdf")


if __name__ == "__main__":
    debug_mode = os.getenv("FLASK_DEBUG", "True").lower() == "true"
    app.run(debug=debug_mode, host="0.0.0.0", port=5000)
