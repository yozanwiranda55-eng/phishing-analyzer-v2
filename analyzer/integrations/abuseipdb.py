"""
abuseipdb.py
Integrasi AbuseIPDB API untuk cek reputasi IP.
Dokumentasi: https://docs.abuseipdb.com/
"""

import requests

BASE_URL = "https://api.abuseipdb.com/api/v2/check"


def check_ip(api_key: str, ip: str, max_age_days: int = 90) -> dict:
    try:
        resp = requests.get(
            BASE_URL,
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": max_age_days},
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        return {
            "found": True,
            "target": ip,
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country_code": data.get("countryCode", ""),
            "isp": data.get("isp", ""),
            "is_tor": data.get("isTor", False),
            "domain": data.get("domain", ""),
        }
    except requests.RequestException as e:
        return {"found": False, "target": ip, "error": str(e)}
