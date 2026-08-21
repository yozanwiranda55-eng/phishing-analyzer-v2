"""
pdf_export.py
Export hasil analisa email phishing jadi laporan PDF menggunakan reportlab.
"""

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
)


def _table(data, col_widths=None):
    if len(data) <= 1:
        data = data + [["-"] * len(data[0])]
    t = Table(data, colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
    ]))
    return t


def generate_pdf_report(result: dict, output_path: str):
    """
    result: dict lengkap hasil analisa (sama struktur dengan yang disimpan
    di AnalysisHistory.result_json), berisi keys:
    filename, analyzed_at, parsed, header_result, iocs, enrichment, risk,
    yara_results, oletools_results
    """
    doc = SimpleDocTemplate(
        output_path, pagesize=letter,
        topMargin=40, bottomMargin=40, leftMargin=40, rightMargin=40,
    )
    styles = getSampleStyleSheet()
    verdict_style = ParagraphStyle(
        "Verdict", parent=styles["Heading2"], textColor=colors.HexColor("#b91c1c"),
    )
    story = []

    # --- Header laporan ---
    story.append(Paragraph("Laporan Analisa Email Phishing", styles["Title"]))
    story.append(Paragraph(f"File: {result.get('filename', '-')}", styles["Normal"]))
    story.append(Paragraph(f"Dianalisa pada: {result.get('analyzed_at', '-')}", styles["Normal"]))
    story.append(Spacer(1, 16))

    # --- Verdict ---
    risk = result.get("risk", {})
    story.append(Paragraph(risk.get("verdict", "-"), verdict_style))
    story.append(Paragraph(f"Risk Score: {risk.get('score', 0)} / 100", styles["Normal"]))
    if risk.get("reasons"):
        story.append(Spacer(1, 6))
        for r in risk["reasons"]:
            story.append(Paragraph(f"&bull; {r}", styles["Normal"]))
    story.append(Spacer(1, 16))

    # --- Info email ---
    parsed = result.get("parsed", {})
    story.append(Paragraph("Informasi Email", styles["Heading2"]))
    info_data = [
        ["Field", "Value"],
        ["Subject", str(parsed.get("subject", "-"))],
        ["From", str(parsed.get("from", "-"))],
        ["To", str(parsed.get("to", "-"))],
        ["Reply-To", str(parsed.get("reply_to", "-"))],
        ["Date", str(parsed.get("date", "-"))],
    ]
    story.append(_table(info_data, col_widths=[100, 380]))
    story.append(Spacer(1, 16))

    # --- Header authentication ---
    header_result = result.get("header_result", {})
    auth = header_result.get("authentication", {})
    story.append(Paragraph("Header Authentication", styles["Heading2"]))
    auth_data = [
        ["Mechanism", "Result"],
        ["SPF", auth.get("spf", "-")],
        ["DKIM", auth.get("dkim", "-")],
        ["DMARC", auth.get("dmarc", "-")],
    ]
    story.append(_table(auth_data, col_widths=[150, 330]))

    mismatches = header_result.get("sender_mismatch", {}).get("mismatches", [])
    if mismatches:
        story.append(Spacer(1, 8))
        story.append(Paragraph("Sender Mismatch:", styles["Heading3"]))
        for m in mismatches:
            story.append(Paragraph(f"&bull; {m}", styles["Normal"]))
    story.append(Spacer(1, 16))

    # --- IOC ---
    iocs = result.get("iocs", {})
    story.append(Paragraph("Indicator of Compromise (IOC)", styles["Heading2"]))
    for label, key in [("URLs", "urls"), ("IPs", "ips"), ("Domains", "domains")]:
        items = iocs.get(key, [])
        story.append(Paragraph(f"{label} ({len(items)})", styles["Heading3"]))
        if items:
            for item in items:
                story.append(Paragraph(item, styles["Normal"]))
        else:
            story.append(Paragraph("-", styles["Normal"]))
    story.append(PageBreak())

    # --- Enrichment: VirusTotal ---
    enrichment = result.get("enrichment", {})
    story.append(Paragraph("Hasil VirusTotal", styles["Heading2"]))
    vt_url_data = [["URL", "Malicious", "Suspicious"]]
    for r in enrichment.get("vt_urls", []):
        vt_url_data.append([r.get("target", "-"), str(r.get("malicious", "N/A")), str(r.get("suspicious", "N/A"))])
    story.append(_table(vt_url_data, col_widths=[320, 80, 80]))
    story.append(Spacer(1, 12))

    # --- Enrichment: AbuseIPDB ---
    story.append(Paragraph("Hasil AbuseIPDB", styles["Heading2"]))
    abuse_data = [["IP", "Confidence Score", "Total Reports"]]
    for r in enrichment.get("abuseipdb_ips", []):
        abuse_data.append([
            r.get("target", "-"),
            str(r.get("abuse_confidence_score", "N/A")),
            str(r.get("total_reports", "-")),
        ])
    story.append(_table(abuse_data, col_widths=[200, 140, 140]))
    story.append(Spacer(1, 12))

    # --- Enrichment: URLhaus ---
    story.append(Paragraph("Hasil URLhaus", styles["Heading2"]))
    urlhaus_data = [["URL", "Status", "Threat"]]
    for r in enrichment.get("urlhaus_urls", []):
        urlhaus_data.append([
            r.get("target", "-"),
            r.get("url_status", "Tidak ditemukan") if r.get("found") else "Tidak ditemukan",
            r.get("threat", "-"),
        ])
    story.append(_table(urlhaus_data, col_widths=[320, 100, 60]))
    story.append(PageBreak())

    # --- Attachment scan: YARA ---
    yara_results = result.get("yara_results", {})
    story.append(Paragraph("Hasil Scan YARA (Attachment)", styles["Heading2"]))
    if yara_results:
        for filename, matches in yara_results.items():
            story.append(Paragraph(filename, styles["Heading3"]))
            for m in matches:
                story.append(Paragraph(
                    f"&bull; {m.get('rule')} ({m.get('severity')}): {m.get('description')}",
                    styles["Normal"],
                ))
    else:
        story.append(Paragraph("Tidak ada match YARA.", styles["Normal"]))
    story.append(Spacer(1, 12))

    # --- Attachment scan: oletools ---
    ole_results = result.get("oletools_results", {})
    story.append(Paragraph("Hasil Scan Macro Office (oletools)", styles["Heading2"]))
    if ole_results:
        for filename, res in ole_results.items():
            story.append(Paragraph(filename, styles["Heading3"]))
            if not res.get("scanned"):
                story.append(Paragraph(res.get("reason", "-"), styles["Normal"]))
                continue
            story.append(Paragraph(f"Has macros: {res.get('has_macros')}", styles["Normal"]))
            for kw in res.get("autoexec_keywords", []):
                story.append(Paragraph(f"&bull; [AutoExec] {kw.get('keyword')}: {kw.get('description')}", styles["Normal"]))
            for kw in res.get("suspicious_keywords", []):
                story.append(Paragraph(f"&bull; [Suspicious] {kw.get('keyword')}: {kw.get('description')}", styles["Normal"]))
    else:
        story.append(Paragraph("Tidak ada attachment Office yang discan.", styles["Normal"]))

    doc.build(story)
    return output_path
