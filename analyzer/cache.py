"""
cache.py
Caching hasil query IOC (VirusTotal, AbuseIPDB, URLhaus, EmailRep) di database
supaya IOC yang sama tidak di-query berulang kali dalam rentang waktu TTL.
"""

from models import db, IOCCache

DEFAULT_TTL_HOURS = 24


def get_cached(source: str, ioc_type: str, value: str, ttl_hours: int = DEFAULT_TTL_HOURS):
    """Return hasil cache kalau ada dan belum expired, else None."""
    entry = IOCCache.query.filter_by(
        source=source, ioc_type=ioc_type, ioc_value=value
    ).first()

    if entry is None:
        return None
    if entry.is_expired(ttl_hours):
        return None

    result = entry.get_result()
    result["_cache_hit"] = True
    return result


def set_cached(source: str, ioc_type: str, value: str, result: dict):
    """Simpan/update hasil query ke cache."""
    import json
    from datetime import datetime

    # Jangan simpan flag internal ke cache
    clean_result = {k: v for k, v in result.items() if k != "_cache_hit"}

    entry = IOCCache.query.filter_by(
        source=source, ioc_type=ioc_type, ioc_value=value
    ).first()

    if entry:
        entry.result_json = json.dumps(clean_result, default=str)
        entry.cached_at = datetime.utcnow()
    else:
        entry = IOCCache(
            source=source,
            ioc_type=ioc_type,
            ioc_value=value,
            result_json=json.dumps(clean_result, default=str),
        )
        db.session.add(entry)

    db.session.commit()


def cached_call(source: str, ioc_type: str, value: str, fetch_fn, ttl_hours: int = DEFAULT_TTL_HOURS):
    """
    Helper: cek cache dulu, kalau miss baru panggil fetch_fn() dan simpan hasilnya.
    fetch_fn: callable tanpa argumen yang return dict hasil query API.
    """
    cached = get_cached(source, ioc_type, value, ttl_hours)
    if cached is not None:
        return cached

    result = fetch_fn()
    # Cuma cache hasil yang valid (found True/False tetap disimpan, error tidak)
    if isinstance(result, dict) and "error" not in result:
        set_cached(source, ioc_type, value, result)
    return result
