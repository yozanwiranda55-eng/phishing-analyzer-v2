"""
urlhaus.py
Integrasi URLhaus (abuse.ch) untuk cek reputasi URL.
Gratis, tidak butuh API key.
Dokumentasi: https://urlhaus-api.abuse.ch/
"""

import requests

BASE_URL = "https://urlhaus-api.abuse.ch/v1"


def check_url(url: str) -> dict:
    try:
        resp = requests.post(
            f"{BASE_URL}/url/", data={"url": url}, timeout=15
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("query_status") != "ok":
            return {"found": False, "target": url}
        return {
            "found": True,
            "target": url,
            "threat": data.get("threat", ""),
            "url_status": data.get("url_status", ""),
            "tags": data.get("tags", []),
            "date_added": data.get("date_added", ""),
        }
    except requests.RequestException as e:
        return {"found": False, "target": url, "error": str(e)}


def check_host(host: str) -> dict:
    """Cek reputasi domain/host (bisa domain atau IP)."""
    try:
        resp = requests.post(
            f"{BASE_URL}/host/", data={"host": host}, timeout=15
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("query_status") != "ok":
            return {"found": False, "target": host}
        return {
            "found": True,
            "target": host,
            "url_count": data.get("url_count", 0),
            "urls": [u.get("url") for u in data.get("urls", [])[:5]],
        }
    except requests.RequestException as e:
        return {"found": False, "target": host, "error": str(e)}
