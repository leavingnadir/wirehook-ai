import re
from typing import List
from urllib.parse import urljoin, urlparse
import httpx
from app.schemas.phishing import URLInspectionResult

URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rb.gy", "cutt.ly", "shorturl.at",
}
SUSPICIOUS_TLDS = {
    ".top", ".xyz", ".biz", ".tk", ".ml", ".ga", ".cf",
    ".gq", ".icu", ".vip", ".work", ".click", ".link",
}


def _has_suspicious_tld(url: str) -> bool:
    hostname = (urlparse(url).hostname or "").lower()
    return any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS)


async def _trace_redirects(start_url: str, max_hops: int = 5) -> List[str]:
    chain = [start_url]
    current = start_url
    timeout = httpx.Timeout(6.0, connect=3.0)
    headers = {"User-Agent": "WireHook-AI-Link-Sandbox/1.0"}

    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            for _ in range(max_hops):
                resp = await client.get(current, headers=headers)
                if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                    next_url = urljoin(current, resp.headers["location"])
                    if next_url in chain:
                        break
                    chain.append(next_url)
                    current = next_url
                else:
                    break
    except Exception:
        pass

    return chain


async def extract_and_inspect_urls(
    raw_headers: str,
    email_body: str,
    explicit_urls: List[str],
) -> List[URLInspectionResult]:
    found_urls = set()
    for raw_url in explicit_urls:
        cleaned = raw_url.strip()
        if cleaned.startswith(("http://", "https://")):
            found_urls.add(cleaned)

    for source_text in (raw_headers, email_body):
        for match in URL_REGEX.findall(source_text or ""):
            cleaned = match.rstrip(".,;:!?")
            found_urls.add(cleaned)

    results: List[URLInspectionResult] = []
    for url in sorted(found_urls)[:15]:
        hostname = (urlparse(url).hostname or "").lower()
        is_shortened = hostname in SHORTENER_DOMAINS
        chain = await _trace_redirects(url)
        final_url = chain[-1]

        results.append(
            URLInspectionResult(
                original_url=url,
                final_url=final_url,
                redirect_chain=chain,
                is_shortened=is_shortened or (len(chain) > 1),
                has_suspicious_tld=_has_suspicious_tld(final_url),
            )
        )

    return results