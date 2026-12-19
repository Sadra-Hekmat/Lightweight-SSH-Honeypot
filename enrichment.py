"""IP geolocation & reputation enrichment (FR-3).

Shared HTTP session, bounded TTL cache (failures cached briefly), private
addresses skipped, and a concurrency cap so a scan burst cannot trip the free
ip-api.com limit (45 req/min) or exhaust sockets.
"""

import asyncio
import ipaddress
import logging
import time

import aiohttp

logger = logging.getLogger("enrichment")

_OK_TTL, _FAIL_TTL, _MAX_CACHE = 24 * 3600, 300, 20_000
_cache: dict[str, tuple[float, dict]] = {}
_session: aiohttp.ClientSession | None = None
_sem = asyncio.Semaphore(4)
_inflight: dict[str, asyncio.Future] = {}
_CFG: dict = {}


def configure(geo_cfg: dict):
    global _CFG
    _CFG = geo_cfg or {}


def _empty() -> dict:
    return {"country": None, "city": None, "asn": None, "abuse_score": None}


async def _get_session() -> aiohttp.ClientSession:
    global _session
    if _session is None or _session.closed:
        _session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=3))
    return _session


async def close():
    if _session and not _session.closed:
        await _session.close()


async def enrich_ip(ip: str) -> dict:
    if not _CFG.get("enabled", True):
        return _empty()
    try:
        if not ipaddress.ip_address(ip).is_global:
            return _empty()
    except ValueError:
        return _empty()

    hit = _cache.get(ip)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    if ip in _inflight:  # coalesce concurrent lookups for the same IP
        return await asyncio.shield(_inflight[ip])

    fut = asyncio.get_running_loop().create_future()
    _inflight[ip] = fut
    try:
        async with _sem:
            result, ok = await _lookup(ip)
        if len(_cache) >= _MAX_CACHE:
            _cache.clear()
        _cache[ip] = (time.monotonic() + (_OK_TTL if ok else _FAIL_TTL), result)
        fut.set_result(result)
        return result
    except BaseException as e:
        fut.set_exception(e) if not fut.done() else None
        fut.exception()  # mark retrieved
        raise
    finally:
        _inflight.pop(ip, None)


async def _lookup(ip: str) -> tuple[dict, bool]:
    result, ok = _empty(), False
    session = await _get_session()
    try:
        async with session.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,city,as"
        ) as resp:
            data = await resp.json(content_type=None)
            if data.get("status") == "success":
                result.update(country=data.get("country"), city=data.get("city"), asn=data.get("as"))
                ok = True
    except Exception as e:
        logger.warning("GeoIP lookup failed for %s: %s", ip, e)

    key = _CFG.get("abuseipdb_api_key", "")
    if key and key != "YOUR_KEY_HERE":
        try:
            async with session.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
            ) as resp:
                result["abuse_score"] = (await resp.json())["data"]["abuseConfidenceScore"]
                ok = True
        except Exception as e:
            logger.warning("AbuseIPDB lookup failed for %s: %s", ip, e)
    return result, ok
