"""
header_analysis.py
Analisa header email untuk deteksi indikator phishing:
- Hasil SPF / DKIM / DMARC (dari header Authentication-Results yang sudah
  dievaluasi oleh mail server penerima, jadi tidak perlu query DNS live)
- Mismatch antara From, Reply-To, dan Return-Path
- Jumlah hop / anomali di Received chain
"""

import re


def _get_header(headers: dict, name: str) -> str:
    """Ambil header case-insensitive."""
    for key, value in headers.items():
        if key.lower() == name.lower():
            if isinstance(value, list):
                return " ".join(value)
            return str(value)
    return ""


def analyze_authentication(headers: dict) -> dict:
    """
    Parse header 'Authentication-Results' untuk ambil status spf/dkim/dmarc.
    Contoh isi header:
    'mx.google.com; spf=pass ...; dkim=pass ...; dmarc=pass ...'
    """
    auth_header = _get_header(headers, "Authentication-Results")

    def extract_result(mechanism: str) -> str:
        match = re.search(rf"{mechanism}=(\w+)", auth_header, re.IGNORECASE)
        return match.group(1).lower() if match else "not_found"

    return {
        "raw_header": auth_header,
        "spf": extract_result("spf"),
        "dkim": extract_result("dkim"),
        "dmarc": extract_result("dmarc"),
    }


def analyze_sender_mismatch(headers: dict, from_list, reply_to_list) -> dict:
    """
    Bandingkan domain From vs Reply-To vs Return-Path.
    Mismatch adalah indikator umum phishing (misal From tampak legit,
    tapi Reply-To ke domain lain).
    """
    return_path = _get_header(headers, "Return-Path")

    def extract_domain(addr) -> str:
        if isinstance(addr, list) and addr:
            addr = addr[0][1] if isinstance(addr[0], (list, tuple)) else addr[0]
        addr = str(addr)
        match = re.search(r"@([\w\.-]+)", addr)
        return match.group(1).lower() if match else ""

    from_domain = extract_domain(from_list)
    reply_to_domain = extract_domain(reply_to_list) if reply_to_list else ""
    return_path_domain = extract_domain(return_path) if return_path else ""

    mismatches = []
    if reply_to_domain and reply_to_domain != from_domain:
        mismatches.append(f"From ({from_domain}) berbeda dengan Reply-To ({reply_to_domain})")
    if return_path_domain and return_path_domain != from_domain:
        mismatches.append(f"From ({from_domain}) berbeda dengan Return-Path ({return_path_domain})")

    return {
        "from_domain": from_domain,
        "reply_to_domain": reply_to_domain,
        "return_path_domain": return_path_domain,
        "mismatches": mismatches,
    }


def analyze_received_chain(received_list) -> dict:
    """
    Ambil info dasar dari Received chain: jumlah hop dan IP pertama
    (biasanya originating IP pengirim asli).
    """
    hops = len(received_list) if received_list else 0
    originating_ip = None

    ip_pattern = re.compile(r"\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?")

    if received_list:
        # Hop terakhir dalam list biasanya paling dekat ke pengirim asli
        last_hop = received_list[-1]
        text = str(last_hop)
        match = ip_pattern.search(text)
        if match:
            originating_ip = match.group(1)

    return {
        "hop_count": hops,
        "originating_ip_guess": originating_ip,
    }


def run_header_analysis(parsed_eml: dict) -> dict:
    headers = parsed_eml.get("headers", {})
    return {
        "authentication": analyze_authentication(headers),
        "sender_mismatch": analyze_sender_mismatch(
            headers, parsed_eml.get("from"), parsed_eml.get("reply_to")
        ),
        "received_chain": analyze_received_chain(parsed_eml.get("received")),
    }
