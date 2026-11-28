"""Phishing / malicious link detection (heuristics, no API required).

scan_text(text) -> (block, reason, urls)
    block  : True if at least one high-risk URL is found
    reason : short human-readable explanation
    urls   : list of all URLs found
"""

from __future__ import annotations

import re

URL_RE = re.compile(
    r"""(?xi)
    \b
    (
        (?:https?://|www\.)          # scheme or www.
        [^\s<>"')]+                  # the rest of the url
    )
    """,
)

# Bare-domain fallback: catches "example.tk" without http://
BARE_DOMAIN_RE = re.compile(
    r"(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+)\b"
)

# TLDs frequently abused for phishing / malware.
SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work",
    "click", "link", "country", "kim", "loan", "men", "download", "stream",
    "racing", "review", "date", "faith", "science", "party", "gdn", "rest",
}

# Real TLDs that are also common file extensions. A bare "name.zip" in chat is
# almost always a filename, so we don't treat it as a link unless it has a
# scheme (http://...). Explicit URLs ending in these are still assessed.
FILELIKE_TLDS = {"zip", "mov"}

# URL shorteners: not malicious by themselves, but hide the real target.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "t.ly", "tiny.cc",
    "bit.do", "soo.gd", "s.id", "v.gd", "shorte.st", "adf.ly",
}

# Popular brands people get tricked into trusting.
BRANDS = [
    "telegram", "facebook", "instagram", "whatsapp", "google", "gmail",
    "apple", "icloud", "microsoft", "paypal", "binance", "coinbase",
    "metamask", "wallet", "aba", "acleda", "wing", "truemoney", "nbc",
]

# Words in a path/host that scream "give us your credentials / money".
BAIT_WORDS = {
    "login", "signin", "verify", "verification", "account", "secure",
    "update", "confirm", "unlock", "suspended", "giveaway", "free",
    "bonus", "airdrop", "claim", "reward", "prize", "winner", "seed",
    "recovery", "private-key", "privatekey", "password", "otp",
}


def _host_of(url: str) -> str:
    u = url
    if u.lower().startswith("www."):
        u = "http://" + u
    m = re.match(r"(?i)^[a-z]+://([^/\\?#@]*@)?([^/\\?#:]+)", u)
    host = (m.group(2) if m else u).lower()
    return host.strip(".")


def _tld_of(host: str) -> str:
    return host.rsplit(".", 1)[-1] if "." in host else ""


def _assess(url: str) -> tuple[int, list[str]]:
    """Return (risk_score, reasons) for one URL. score >= 3 => block."""
    score = 0
    reasons: list[str] = []
    low = url.lower()
    host = _host_of(url)
    tld = _tld_of(host)

    # Credentials embedded in URL (user:pass@host) — classic phishing.
    if re.search(r"(?i)^[a-z]+://[^/@\s]+@", url):
        score += 3
        reasons.append("embedded credentials in URL")

    # IP-address host instead of a domain.
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 3
        reasons.append("raw IP address link")

    # Punycode / homograph attack.
    if "xn--" in host:
        score += 3
        reasons.append("punycode (lookalike) domain")

    # Suspicious TLD.
    if tld in SUSPICIOUS_TLDS:
        score += 2
        reasons.append(f"high-risk domain .{tld}")

    # URL shortener hiding the real destination.
    if host in SHORTENERS:
        score += 2
        reasons.append("shortened/hidden link")

    # Brand name appearing NOT as the real registered domain
    # (e.g. telegram-login.xyz, facebook.secure-verify.top).
    for brand in BRANDS:
        if brand in host:
            # real domain would be brand.com / brand.org etc. — check that the
            # registrable part actually starts with the brand.
            parts = host.split(".")
            registrable = ".".join(parts[-2:]) if len(parts) >= 2 else host
            if not registrable.startswith(brand):
                score += 3
                reasons.append(f"impersonates '{brand}'")
                break

    # Bait words.
    hits = {w for w in BAIT_WORDS if w in low}
    if hits:
        score += 1
        reasons.append("phishing keywords (" + ", ".join(sorted(hits)[:3]) + ")")

    # Too many subdomains (a.b.c.d.e.com) — common in phishing.
    if host.count(".") >= 4:
        score += 1
        reasons.append("many subdomains")

    # "@" trick anywhere in the raw url.
    if "@" in url.split("//", 1)[-1].split("/", 1)[0] and "mailto:" not in low:
        score += 2
        reasons.append("'@' redirect trick")

    return score, reasons


def scan_text(text: str | None) -> tuple[bool, str, list[str]]:
    if not text:
        return False, "no links", []

    urls = [m.group(1) for m in URL_RE.finditer(text)]

    # Bare domains with a suspicious TLD, if no explicit URL already covers them.
    # Skip ".zip"/".mov": although they are real TLDs, a bare token like
    # "setup.zip" or "clip.mov" is almost always a FILENAME in chat, not a link.
    # A genuine link to one still needs a scheme (http://evil.zip) and is caught
    # by URL_RE above.
    joined = " ".join(urls)
    for m in BARE_DOMAIN_RE.finditer(text):
        dom = m.group(1)
        tld = _tld_of(dom.lower())
        if dom not in joined and tld in SUSPICIOUS_TLDS and tld not in FILELIKE_TLDS:
            urls.append(dom)

    if not urls:
        return False, "no links", []

    worst = 0
    worst_reasons: list[str] = []
    worst_url = ""
    for url in urls:
        score, reasons = _assess(url)
        if score > worst:
            worst, worst_reasons, worst_url = score, reasons, url

    if worst >= 3:
        return True, f"{worst_url} — " + "; ".join(worst_reasons), urls
    if worst >= 2:
        # Medium risk: report but let caller decide (treated as warn).
        return False, f"suspicious link: {worst_url} — " + "; ".join(worst_reasons), urls
    return False, "links look ok", urls


async def _resolve(url: str, timeout: float = 6.0) -> str | None:
    """Follow redirects of a shortened link to reveal the real destination.
    HEAD only (no body) — low risk, we never download the target's content."""
    import httpx

    u = ("http://" + url) if url.lower().startswith("www.") else url
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=timeout,
                                     max_redirects=5) as c:
            try:
                r = await c.head(u)
            except httpx.HTTPError:
                # some hosts reject HEAD — open a GET but don't read the body
                async with c.stream("GET", u) as r:  # type: ignore
                    return str(r.url)
            return str(r.url)
    except Exception:  # noqa: BLE001
        return None


async def scan_text_async(text: str | None) -> tuple[bool, str, list[str]]:
    """Like scan_text(), but also resolves shortened links and re-checks the
    real destination."""
    block, reason, urls = scan_text(text)
    if block or not urls:
        return block, reason, urls
    for url in urls:
        if _host_of(url) in SHORTENERS:
            final = await _resolve(url)
            if final and _host_of(final) not in SHORTENERS:
                score, reasons = _assess(final)
                if score >= 3:
                    return True, f"shortlink {url} → {final} — " + "; ".join(reasons), urls
    return block, reason, urls
