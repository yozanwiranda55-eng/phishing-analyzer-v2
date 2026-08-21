"""
eml_processor.py
Parsing file .eml -> struktur data terpusat (header, body, attachment).
Menggunakan library `mail-parser`.
"""

import base64
import hashlib
import mailparser


def _decode_payload(payload) -> bytes:
    """Attachment payload dari mail-parser biasanya string base64."""
    if not payload:
        return b""
    if isinstance(payload, bytes):
        return payload
    try:
        return base64.b64decode(payload)
    except Exception:
        try:
            return payload.encode("utf-8", errors="ignore")
        except Exception:
            return b""


def parse_eml(file_path: str) -> dict:
    """
    Parse file .eml dan kembalikan dict berisi informasi penting:
    - headers mentah
    - from/to/cc/subject/date
    - body text & html
    - daftar attachment (nama, tipe, hash, raw bytes untuk scanning)
    - Received chain (untuk analisa routing)

    NOTE: setiap item di attachments punya key '_raw_bytes' yang berisi
    konten file mentah — dipakai untuk YARA/oletools scanning saja, WAJIB
    di-strip sebelum hasil disimpan ke database/history (lihat
    analyzer/report_builder.py -> strip_raw_bytes()).
    """
    mail = mailparser.parse_from_file(file_path)

    attachments = []
    for att in mail.attachments:
        raw_bytes = _decode_payload(att.get("payload"))

        attachments.append({
            "filename": att.get("filename", "unknown"),
            "content_type": att.get("mail_content_type", "unknown"),
            "size_bytes": len(raw_bytes),
            "md5": hashlib.md5(raw_bytes).hexdigest() if raw_bytes else None,
            "sha1": hashlib.sha1(raw_bytes).hexdigest() if raw_bytes else None,
            "sha256": hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else None,
            "_raw_bytes": raw_bytes,
        })

    result = {
        "subject": mail.subject or "",
        "from": mail.from_ or [],
        "to": mail.to or [],
        "cc": mail.cc or [],
        "reply_to": mail.reply_to or [],
        "date": str(mail.date) if mail.date else "",
        "body_text": "\n".join(mail.text_plain) if mail.text_plain else "",
        "body_html": "\n".join(mail.text_html) if mail.text_html else "",
        "headers": dict(mail.headers) if mail.headers else {},
        "received": mail.received or [],
        "attachments": attachments,
        "message_id": mail.message_id or "",
    }
    return result
