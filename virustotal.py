"""VirusTotal file scanning (API v3).

We scan by SHA-256 hash first (free, fast, private — nothing is uploaded).
If VirusTotal has never seen the file and VT_UPLOAD_UNKNOWN is enabled, we
optionally upload it for analysis.

Needs a free API key from https://www.virustotal.com/gui/my-apikey
(set VT_API_KEY in your .env).
"""

from __future__ import annotations

import hashlib
import logging

import httpx

log = logging.getLogger("virustotal")

VT_BASE = "https://www.virustotal.com/api/v3"


class VTResult:
    def __init__(self, found: bool, malicious: int = 0, suspicious: int = 0,
                 total: int = 0, permalink: str = "", note: str = ""):
        self.found = found
        self.malicious = malicious
        self.suspicious = suspicious
        self.total = total
        self.permalink = permalink
        self.note = note

    @property
    def is_dangerous(self) -> bool:
        # Treat 1+ malicious OR 2+ suspicious as dangerous.
        return self.malicious >= 1 or self.suspicious >= 2

    def summary(self) -> str:
        if not self.found:
            return f"VirusTotal: ឯកសារមិនស្គាល់ ({self.note})"
        return (f"VirusTotal: រកឃើញ malware {self.malicious} / "
                f"គួរសង្ស័យ {self.suspicious} ក្នុងចំណោម {self.total} engines")


def sha256_of(data: bytes) -> str:
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


async def scan_bytes(
    data: bytes,
    api_key: str,
    *,
    upload_unknown: bool = False,
    timeout: float = 12.0,
) -> VTResult:
    """Look up a file on VirusTotal by hash; optionally upload if unknown."""
    if not api_key:
        return VTResult(False, note="no API key")

    digest = sha256_of(data)
    headers = {"x-apikey": api_key}

    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            r = await client.get(f"{VT_BASE}/files/{digest}", headers=headers)
        except httpx.HTTPError as e:
            log.warning("VT request error: %s", e)
            return VTResult(False, note=f"request error: {e}")

        if r.status_code == 200:
            try:
                return _parse_report(r.json(), digest)
            except ValueError:  # non-JSON body
                return VTResult(False, note="invalid JSON from VirusTotal")

        if r.status_code == 404:
            if not upload_unknown:
                return VTResult(False, note="not seen before (upload disabled)")
            return await _upload_and_wait(client, data, headers, digest)

        if r.status_code == 401:
            return VTResult(False, note="invalid API key")
        if r.status_code == 429:
            return VTResult(False, note="rate limited (free tier = 4 req/min)")

        return VTResult(False, note=f"HTTP {r.status_code}")


def _parse_report(payload: dict, digest: str) -> VTResult:
    try:
        stats = payload["data"]["attributes"]["last_analysis_stats"]
    except (KeyError, TypeError):
        return VTResult(False, note="no analysis stats")
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    total = sum(int(v) for v in stats.values())
    return VTResult(
        True, malicious, suspicious, total,
        permalink=f"https://www.virustotal.com/gui/file/{digest}",
    )


async def _upload_and_wait(client, data, headers, digest) -> VTResult:
    """Upload an unknown file and poll for the analysis result."""
    import asyncio

    # Files >32MB need a special upload URL; keep it simple here.
    if len(data) > 32 * 1024 * 1024:
        return VTResult(False, note="too large to upload (>32MB)")
    try:
        up = await client.post(
            f"{VT_BASE}/files", headers=headers,
            files={"file": ("file.bin", data)},
        )
        if up.status_code not in (200, 201):
            return VTResult(False, note=f"upload HTTP {up.status_code}")
        analysis_id = up.json()["data"]["id"]

        for _ in range(6):  # ~ up to 24s (kept short so scans stay responsive)
            await asyncio.sleep(4)
            a = await client.get(f"{VT_BASE}/analyses/{analysis_id}", headers=headers)
            if a.status_code != 200:
                continue
            attr = a.json()["data"]["attributes"]
            if attr.get("status") == "completed":
                stats = attr.get("stats", {})
                malicious = int(stats.get("malicious", 0))
                suspicious = int(stats.get("suspicious", 0))
                total = sum(int(v) for v in stats.values())
                return VTResult(
                    True, malicious, suspicious, total,
                    permalink=f"https://www.virustotal.com/gui/file/{digest}",
                )
        return VTResult(False, note="analysis timed out")
    except (httpx.HTTPError, KeyError, TypeError, ValueError) as e:
        return VTResult(False, note=f"upload error: {e}")
