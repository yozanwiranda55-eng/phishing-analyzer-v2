"""
rate_limiter.py
Rate limiter sederhana berbasis waktu untuk membatasi jumlah request
ke API dengan quota ketat (misal VirusTotal free tier: 4 req/menit).

Default konservatif: 2 request/menit (lebih aman dari limit resmi 4/menit,
supaya ada buffer kalau ada proses lain yang juga pakai quota yang sama).
Bisa diatur lewat environment variable VT_RATE_LIMIT_PER_MINUTE.
"""

import os
import time
import threading

_lock = threading.Lock()
_last_call_times = []


def _get_max_per_minute() -> int:
    try:
        return int(os.getenv("VT_RATE_LIMIT_PER_MINUTE", "2"))
    except ValueError:
        return 2


def wait_for_slot():
    """
    Blocking wait sampai ada slot request tersedia sesuai rate limit.
    Panggil ini SEBELUM setiap request ke API yang dibatasi (misal VirusTotal).
    """
    max_per_minute = _get_max_per_minute()
    if max_per_minute <= 0:
        return  # rate limit dimatikan

    min_interval = 60.0 / max_per_minute

    with _lock:
        now = time.time()
        # buang catatan lebih dari 60 detik lalu
        global _last_call_times
        _last_call_times = [t for t in _last_call_times if now - t < 60]

        if _last_call_times:
            elapsed_since_last = now - _last_call_times[-1]
            if elapsed_since_last < min_interval:
                sleep_time = min_interval - elapsed_since_last
                time.sleep(sleep_time)

        _last_call_times.append(time.time())
