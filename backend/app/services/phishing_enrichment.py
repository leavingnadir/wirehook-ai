import asyncio
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
from app.schemas.phishing import URLInspectionResult
from app.schemas.threat_intel import EnrichedIOC
from app.services.abuseipdb_service import check_abuseipdb
from app.services.ssl_inspector import inspect_ssl_cert
from app.services.virustotal_service import check_virustotal
from app.services.whois_service import check_whois


async def _enrich_origin_ip(ip_addr: str) -> EnrichedIOC:
    vt_res, abuse_res = await asyncio.gather(
        check_virustotal(ip_addr, "ip"),
        check_abuseipdb(ip_addr),
    )
    score = 0
    if vt_res.malicious > 0:
        score += min(50, vt_res.malicious * 10)
    if abuse_res.abuse_confidence_score > 0:
        score += int(abuse_res.abuse_confidence_score * 0.5)

    return EnrichedIOC(
        indicator=ip_addr,
        indicator_type="ip",
        risk_score=min(100, score),
        virustotal=vt_res,
        abuseipdb=abuse_res,
    )


async def _enrich_single_url(url_item: URLInspectionResult) -> URLInspectionResult:
    parsed = urlparse(url_item.final_url)
    hostname = (parsed.hostname or "").lower()

    vt_task = check_virustotal(url_item.final_url, "url")
    whois_task = check_whois(hostname) if hostname else asyncio.sleep(0, result=None)
    ssl_task = inspect_ssl_cert(hostname) if parsed.scheme == "https" and hostname else asyncio.sleep(0, result=None)

    vt_res, whois_res, ssl_res = await asyncio.gather(vt_task, whois_task, ssl_task)

    score = 0
    if vt_res and vt_res.malicious > 0:
        score += min(60, vt_res.malicious * 12)
    if whois_res and whois_res.is_newly_registered:
        score += 25
    if ssl_res and not ssl_res.is_valid:
        score += 15
    if url_item.has_suspicious_tld:
        score += 15
    if url_item.is_shortened:
        score += 10

    url_item.enrichment = EnrichedIOC(
        indicator=url_item.final_url,
        indicator_type="url",
        risk_score=min(100, score),
        virustotal=vt_res,
        whois=whois_res,
        ssl_cert=ssl_res,
    )
    return url_item


async def enrich_phishing_indicators(
    originating_ip: Optional[str],
    inspected_urls: List[URLInspectionResult],
    is_spoofed: bool,
    auth_results: Dict[str, str],
) -> Tuple[List[URLInspectionResult], Optional[EnrichedIOC], int]:
    ip_task = _enrich_origin_ip(originating_ip) if originating_ip else asyncio.sleep(0, result=None)
    url_tasks = [_enrich_single_url(item) for item in inspected_urls]

    gathered = await asyncio.gather(ip_task, *url_tasks)
    origin_enrichment: Optional[EnrichedIOC] = gathered[0]
    enriched_urls: List[URLInspectionResult] = list(gathered[1:])

    # Aggregate baseline risk score (0 - 100)
    total_risk = 0
    if is_spoofed:
        total_risk += 30
    if auth_results.get("spf") in ("fail", "softfail"):
        total_risk += 15
    if auth_results.get("dkim") == "fail":
        total_risk += 15
    if auth_results.get("dmarc") == "fail":
        total_risk += 20
    if origin_enrichment:
        total_risk += int(origin_enrichment.risk_score * 0.4)
    if enriched_urls:
        max_url_score = max((u.enrichment.risk_score for u in enriched_urls if u.enrichment), default=0)
        total_risk += int(max_url_score * 0.6)

    return enriched_urls, origin_enrichment, min(100, total_risk)