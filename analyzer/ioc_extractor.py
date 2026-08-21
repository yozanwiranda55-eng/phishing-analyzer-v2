"""
ioc_extractor.py
Extract Indicator of Compromise (IOC) dari isi email: URL, domain, IP.
Regex sengaja dibuat cukup umum untuk menangkap URL yang di-obfuscate
sederhana (misal hxxp://, [.] ) yang sering dipakai di laporan phishing.
"""

import re
import tldextract

URL_REGEX = re.compile(
    r"""(?i)\b((?:https?)://[^\s"'<>\)\]]+)""",
)

IP_REGEX = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)

EMAIL_REGEX = re.compile(
    r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"
)


def _defang_normalize(text: str) -> str:
    """
    Normalisasi teks yang di-defang SEBELUM di-regex, misal:
    hxxp:// -> http://, [.] -> ., (.) -> ., [dot] -> .
    Dilakukan di seluruh teks dulu supaya bracket [.] tidak memutus match URL.
    """
    text = re.sub(r"hxxps", "https", text, flags=re.IGNORECASE)
    text = re.sub(r"hxxp", "http", text, flags=re.IGNORECASE)
    text = text.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
    return text


def extract_urls(text: str) -> list:
    if not text:
        return []
    normalized_text = _defang_normalize(text)
    found = URL_REGEX.findall(normalized_text)
    cleaned = sorted(set(u.strip().rstrip(".,;") for u in found))
    return cleaned


def extract_ips(text: str) -> list:
    if not text:
        return []
    normalized_text = _defang_normalize(text)
    return sorted(set(IP_REGEX.findall(normalized_text)))


def extract_emails(text: str) -> list:
    if not text:
        return []
    normalized_text = _defang_normalize(text)
    return sorted(set(EMAIL_REGEX.findall(normalized_text)))


def extract_domains(urls: list) -> list:
    domains = set()
    for url in urls:
        ext = tldextract.extract(url)
        if ext.domain and ext.suffix:
            domains.add(f"{ext.domain}.{ext.suffix}")
    return sorted(domains)


def extract_all_iocs(parsed_eml: dict) -> dict:
    """
    Kumpulkan IOC dari body text, body html, dan header penting (Received, Subject).
    """
    combined_text = "\n".join([
        parsed_eml.get("body_text", ""),
        parsed_eml.get("body_html", ""),
        parsed_eml.get("subject", ""),
        " ".join(str(r) for r in parsed_eml.get("received", [])),
    ])

    urls = extract_urls(combined_text)
    ips = extract_ips(combined_text)
    domains = extract_domains(urls)
    emails = extract_emails(combined_text)

    return {
        "urls": urls,
        "ips": ips,
        "domains": domains,
        "emails": emails,
    }
