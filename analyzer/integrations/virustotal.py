"""
virustotal.py
Integrasi VirusTotal API v3 untuk cek reputasi URL, domain, IP, dan hash file.
Dokumentasi: https://docs.virustotal.com/reference/overview
"""

import base64
import requests

from analyzer.rate_limiter import wait_for_slot

BASE_URL = "https://www.virustotal.com/api/v3"


def _headers(api_key: str) -> dict:
    return {"x-apikey": api_key}


def check_url(api_key: str, url: str) -> dict:
    """VT butuh URL di-encode base64 (url-safe, tanpa padding) sebagai ID."""
    try:
        wait_for_slot()
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        resp = requests.get(
            f"{BASE_URL}/urls/{url_id}", headers=_headers(api_key), timeout=15
        )
        if resp.status_code == 404:
            return {"found": False, "target": url}
        resp.raise_for_status()
        data = resp.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})
        return {
            "found": True,
            "target": url,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": data.get("reputation", 0),
        }
    except requests.RequestException as e:
        return {"found": False, "target": url, "error": str(e)}


def check_ip(api_key: str, ip: str) -> dict:
    try:
        wait_for_slot()
        resp = requests.get(
            f"{BASE_URL}/ip_addresses/{ip}", headers=_headers(api_key), timeout=15
        )
        if resp.status_code == 404:
            return {"found": False, "target": ip}
        resp.raise_for_status()
        data = resp.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})
        return {
            "found": True,
            "target": ip,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "country": data.get("country", ""),
            "as_owner": data.get("as_owner", ""),
        }
    except requests.RequestException as e:
        return {"found": False, "target": ip, "error": str(e)}


def check_domain(api_key: str, domain: str) -> dict:
    try:
        wait_for_slot()
        resp = requests.get(
            f"{BASE_URL}/domains/{domain}", headers=_headers(api_key), timeout=15
        )
        if resp.status_code == 404:
            return {"found": False, "target": domain}
        resp.raise_for_status()
        data = resp.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})
        return {
            "found": True,
            "target": domain,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "reputation": data.get("reputation", 0),
        }
    except requests.RequestException as e:
        return {"found": False, "target": domain, "error": str(e)}


def check_file_hash(api_key: str, sha256: str) -> dict:
    try:
        wait_for_slot()
        resp = requests.get(
            f"{BASE_URL}/files/{sha256}", headers=_headers(api_key), timeout=15
        )
        if resp.status_code == 404:
            return {"found": False, "target": sha256}
        resp.raise_for_status()
        data = resp.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})
        return {
            "found": True,
            "target": sha256,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "type_description": data.get("type_description", ""),
        }
    except requests.RequestException as e:
        return {"found": False, "target": sha256, "error": str(e)}
