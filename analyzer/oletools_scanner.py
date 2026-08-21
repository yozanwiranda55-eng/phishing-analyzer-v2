"""
oletools_scanner.py
Deteksi macro VBA berbahaya di attachment Office (.doc, .docm, .xls, .xlsm, .ppt, dst)
menggunakan library `oletools` (olevba).
"""

from oletools.olevba import VBA_Parser

# Extension yang layak dicek (skip file yang jelas bukan Office/OLE)
OFFICE_EXTENSIONS = (
    ".doc", ".docm", ".docx", ".dot", ".dotm",
    ".xls", ".xlsm", ".xlsx", ".xlt", ".xltm",
    ".ppt", ".pptm", ".pptx", ".pps", ".ppsm",
    ".rtf",
)


def _is_office_file(filename: str) -> bool:
    return filename.lower().endswith(OFFICE_EXTENSIONS)


def scan_attachment(filename: str, data: bytes) -> dict:
    """
    Analisa satu attachment untuk macro berbahaya.
    Return dict dengan has_macros, autoexec, suspicious_keywords, ioc_found.
    """
    if not data or not _is_office_file(filename):
        return {"scanned": False, "reason": "Bukan file Office/OLE atau kosong"}

    try:
        vba_parser = VBA_Parser(filename, data=data)
    except Exception as e:
        return {"scanned": False, "reason": f"Gagal parsing: {e}"}

    result = {
        "scanned": True,
        "has_macros": False,
        "autoexec_keywords": [],
        "suspicious_keywords": [],
        "ioc_found": [],
    }

    try:
        result["has_macros"] = vba_parser.detect_vba_macros()

        if result["has_macros"]:
            # analyze_macros() -> list of (kw_type, keyword, description)
            # kw_type: 'AutoExec' | 'Suspicious' | 'IOC' | 'Hex String' | dst
            for kw_type, keyword, description in vba_parser.analyze_macros():
                entry = {"keyword": keyword, "description": description}
                if kw_type == "AutoExec":
                    result["autoexec_keywords"].append(entry)
                elif kw_type == "Suspicious":
                    result["suspicious_keywords"].append(entry)
                elif kw_type == "IOC":
                    result["ioc_found"].append(entry)
    except Exception as e:
        result["error"] = str(e)
    finally:
        try:
            vba_parser.close()
        except Exception:
            pass

    return result


def scan_attachments(attachments: list) -> dict:
    """
    Scan semua attachment Office dalam list.
    Return dict {filename: scan_result} hanya untuk file yang discan (Office/OLE).
    """
    results = {}
    for att in attachments:
        filename = att.get("filename", "unknown")
        if not _is_office_file(filename):
            continue
        raw = att.get("_raw_bytes")
        results[filename] = scan_attachment(filename, raw)
    return results


def has_high_risk_macro(scan_result: dict) -> bool:
    """Helper untuk scoring: True kalau ada autoexec + suspicious keyword sekaligus."""
    if not scan_result.get("scanned") or not scan_result.get("has_macros"):
        return False
    return bool(scan_result.get("autoexec_keywords")) and bool(scan_result.get("suspicious_keywords"))
