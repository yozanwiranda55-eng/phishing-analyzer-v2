"""
yara_scanner.py
Scan attachment (raw bytes) menggunakan ruleset YARA di folder /rules.
Membutuhkan library `yara-python`.
"""

import os
import yara

RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "rules")

_compiled_rules = None


def _load_rules():
    """Compile semua file .yar/.yara di folder rules/. Di-cache di memory."""
    global _compiled_rules
    if _compiled_rules is not None:
        return _compiled_rules

    rule_files = {}
    if os.path.isdir(RULES_DIR):
        for fname in os.listdir(RULES_DIR):
            if fname.endswith((".yar", ".yara")):
                # namespace = nama file tanpa extension
                namespace = os.path.splitext(fname)[0]
                rule_files[namespace] = os.path.join(RULES_DIR, fname)

    if not rule_files:
        _compiled_rules = None
        return None

    _compiled_rules = yara.compile(filepaths=rule_files)
    return _compiled_rules


def scan_bytes(data: bytes, filename: str = "") -> list:
    """
    Scan raw bytes dengan semua rule YARA yang ada.
    Return list of dict: [{rule, description, severity, tags}, ...]
    """
    if not data:
        return []

    rules = _load_rules()
    if rules is None:
        return []

    try:
        matches = rules.match(data=data)
    except Exception as e:
        return [{"rule": "SCAN_ERROR", "description": str(e), "severity": "unknown", "tags": []}]

    results = []
    for m in matches:
        meta = getattr(m, "meta", {}) or {}
        results.append({
            "rule": m.rule,
            "description": meta.get("description", ""),
            "severity": meta.get("severity", "unknown"),
            "tags": list(m.tags) if hasattr(m, "tags") else [],
        })
    return results


def scan_attachments(attachments: list) -> dict:
    """
    Scan semua attachment dalam list (masing-masing punya key '_raw_bytes').
    Return dict {filename: [match, ...]} hanya untuk yang ada match.
    """
    results = {}
    for att in attachments:
        raw = att.get("_raw_bytes")
        if not raw:
            continue
        matches = scan_bytes(raw, att.get("filename", ""))
        if matches:
            results[att.get("filename", "unknown")] = matches
    return results
