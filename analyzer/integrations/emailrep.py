"""
emailrep.py
Integrasi EmailRep.io untuk cek reputasi alamat email pengirim.
API key opsional (tanpa key tetap bisa query dengan limit lebih rendah).
Dokumentasi: https://emailrep.io/docs/
"""

import requests

BASE_URL = "https://emailrep.io"


def check_email(email: str, api_key: str = "") -> dict:
    headers = {"Accept": "application/json"}
    if api_key:
        headers["Key"] = api_key

    try:
        resp = requests.get(f"{BASE_URL}/{email}", headers=headers, timeout=15)
        if resp.status_code == 429:
            return {"found": False, "target": email, "error": "Rate limited"}
        resp.raise_for_status()
        data = resp.json()
        details = data.get("details", {})
        return {
            "found": True,
            "target": email,
            "reputation": data.get("reputation", "unknown"),
            "suspicious": data.get("suspicious", False),
            "references": data.get("references", 0),
            "blacklisted": details.get("blacklisted", False),
            "malicious_activity": details.get("malicious_activity", False),
            "days_since_domain_creation": details.get("days_since_domain_creation"),
            "domain_exists": details.get("domain_exists", None),
        }
    except requests.RequestException as e:
        return {"found": False, "target": email, "error": str(e)}
