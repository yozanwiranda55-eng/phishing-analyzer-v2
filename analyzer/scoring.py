"""
scoring.py
Agregasi semua hasil analisa (header, IOC, VT, AbuseIPDB, URLhaus, EmailRep)
jadi satu skor risiko dan verdict akhir.

Skema skor sederhana (0-100), bisa disesuaikan bobotnya sesuai kebutuhan.
"""


def compute_risk_score(header_result: dict, ioc_results: dict,
                        yara_results: dict = None, oletools_results: dict = None) -> dict:
    score = 0
    reasons = []
    yara_results = yara_results or {}
    oletools_results = oletools_results or {}

    # --- Header-based ---
    auth = header_result.get("authentication", {})
    if auth.get("spf") == "fail":
        score += 15
        reasons.append("SPF gagal (fail)")
    if auth.get("dkim") == "fail":
        score += 15
        reasons.append("DKIM gagal (fail)")
    if auth.get("dmarc") == "fail":
        score += 15
        reasons.append("DMARC gagal (fail)")

    mismatches = header_result.get("sender_mismatch", {}).get("mismatches", [])
    if mismatches:
        score += 10 * len(mismatches)
        reasons.extend(mismatches)

    # --- IOC-based (VirusTotal, AbuseIPDB, URLhaus, EmailRep) ---
    for url_result in ioc_results.get("vt_urls", []):
        if url_result.get("found") and url_result.get("malicious", 0) > 0:
            score += 20
            reasons.append(f"URL terdeteksi malicious di VirusTotal: {url_result['target']}")

    for ip_result in ioc_results.get("vt_ips", []):
        if ip_result.get("found") and ip_result.get("malicious", 0) > 0:
            score += 15
            reasons.append(f"IP terdeteksi malicious di VirusTotal: {ip_result['target']}")

    for domain_result in ioc_results.get("vt_domains", []):
        if domain_result.get("found") and domain_result.get("malicious", 0) > 0:
            score += 15
            reasons.append(f"Domain terdeteksi malicious di VirusTotal: {domain_result['target']}")

    for ip_result in ioc_results.get("abuseipdb_ips", []):
        conf = ip_result.get("abuse_confidence_score", 0)
        if ip_result.get("found") and conf >= 50:
            score += 15
            reasons.append(f"IP {ip_result['target']} punya AbuseIPDB confidence {conf}%")

    for url_result in ioc_results.get("urlhaus_urls", []):
        if url_result.get("found") and url_result.get("url_status") == "online":
            score += 20
            reasons.append(f"URL aktif di URLhaus sebagai {url_result.get('threat')}: {url_result['target']}")

    for email_result in ioc_results.get("emailrep_senders", []):
        if email_result.get("found") and (
            email_result.get("suspicious") or email_result.get("malicious_activity")
        ):
            score += 15
            reasons.append(f"Alamat pengirim {email_result['target']} ditandai suspicious di EmailRep")

    # --- Attachment-based (YARA & oletools) ---
    for filename, matches in yara_results.items():
        for m in matches:
            severity = m.get("severity", "unknown")
            if severity == "high":
                score += 25
            elif severity == "medium":
                score += 15
            else:
                score += 5
            reasons.append(f"YARA match di {filename}: {m.get('rule')} ({severity})")

    for filename, res in oletools_results.items():
        if not res.get("scanned") or not res.get("has_macros"):
            continue
        if res.get("autoexec_keywords") and res.get("suspicious_keywords"):
            score += 25
            reasons.append(f"Macro berbahaya (autoexec + suspicious) di attachment {filename}")
        elif res.get("suspicious_keywords"):
            score += 15
            reasons.append(f"Macro dengan keyword suspicious di attachment {filename}")
        elif res.get("has_macros"):
            score += 5
            reasons.append(f"Attachment {filename} mengandung macro (belum tentu berbahaya)")

    score = min(score, 100)

    if score >= 60:
        verdict = "HIGH RISK - Kemungkinan besar phishing"
    elif score >= 30:
        verdict = "MEDIUM RISK - Perlu investigasi lebih lanjut"
    elif score > 0:
        verdict = "LOW RISK - Ada indikator kecil, tetap waspada"
    else:
        verdict = "CLEAN - Tidak ditemukan indikator mencurigakan"

    return {
        "score": score,
        "verdict": verdict,
        "reasons": reasons,
    }
