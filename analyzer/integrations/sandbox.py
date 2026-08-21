"""
sandbox.py
Connector opsional ke sandbox dinamis (CAPEv2 atau Cuckoo Sandbox) untuk
analisa perilaku attachment secara dinamis (menjalankan file di VM terisolasi
dan mengamati behavior-nya: network call, file dropped, registry change, dst).

PENTING: Ini BUKAN plug-and-play. Sandbox harus di-deploy terpisah
(server/VM sendiri di luar app ini) - lihat docs/sandbox_integration.md
untuk panduan setup. Modul ini cuma HTTP client ke REST API sandbox yang
sudah berjalan.

Nonaktif secara default. Aktifkan dengan set SANDBOX_ENABLED=True dan
SANDBOX_BASE_URL + SANDBOX_API_KEY di .env
"""

import os
import time
import requests

SANDBOX_BASE_URL = os.getenv("SANDBOX_BASE_URL", "").rstrip("/")
SANDBOX_API_KEY = os.getenv("SANDBOX_API_KEY", "")
SANDBOX_ENABLED = os.getenv("SANDBOX_ENABLED", "False").lower() == "true"


def _headers() -> dict:
    headers = {}
    if SANDBOX_API_KEY:
        headers["Authorization"] = f"Bearer {SANDBOX_API_KEY}"
    return headers


def is_enabled() -> bool:
    return SANDBOX_ENABLED and bool(SANDBOX_BASE_URL)


def submit_file(filename: str, data: bytes) -> dict:
    """
    Submit file ke sandbox untuk dianalisa.
    Endpoint mengikuti konvensi CAPEv2 REST API: POST /apiv2/tasks/create/file/
    Return dict berisi task_id kalau sukses.
    """
    if not is_enabled():
        return {"submitted": False, "reason": "Sandbox tidak diaktifkan (SANDBOX_ENABLED=False)"}

    try:
        resp = requests.post(
            f"{SANDBOX_BASE_URL}/apiv2/tasks/create/file/",
            headers=_headers(),
            files={"file": (filename, data)},
            timeout=30,
        )
        resp.raise_for_status()
        result = resp.json()
        task_id = result.get("data", {}).get("task_ids", [None])[0]
        return {"submitted": True, "task_id": task_id}
    except requests.RequestException as e:
        return {"submitted": False, "reason": str(e)}


def get_task_status(task_id) -> str:
    """Endpoint: GET /apiv2/tasks/view/<task_id>/"""
    try:
        resp = requests.get(
            f"{SANDBOX_BASE_URL}/apiv2/tasks/view/{task_id}/",
            headers=_headers(), timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        return data.get("data", {}).get("status", "unknown")
    except requests.RequestException:
        return "error"


def get_report(task_id) -> dict:
    """Endpoint: GET /apiv2/tasks/report/<task_id>/ (JSON report lengkap)"""
    try:
        resp = requests.get(
            f"{SANDBOX_BASE_URL}/apiv2/tasks/report/{task_id}/",
            headers=_headers(), timeout=30,
        )
        resp.raise_for_status()
        return resp.json()
    except requests.RequestException as e:
        return {"error": str(e)}


def submit_and_wait(filename: str, data: bytes, poll_interval: int = 10, timeout: int = 300) -> dict:
    """
    Helper sinkron: submit file, poll status sampai selesai atau timeout,
    lalu ambil report. Cocok dipanggil dari background job/worker -
    JANGAN dipanggil langsung dari request Flask (bisa blocking lama).
    """
    submission = submit_file(filename, data)
    if not submission.get("submitted"):
        return submission

    task_id = submission["task_id"]
    elapsed = 0
    while elapsed < timeout:
        status = get_task_status(task_id)
        if status in ("reported", "completed"):
            return get_report(task_id)
        if status == "error":
            return {"error": "Sandbox task gagal diproses"}
        time.sleep(poll_interval)
        elapsed += poll_interval

    return {"error": "Timeout menunggu hasil sandbox"}
