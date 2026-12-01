import asyncio
from typing import List
from app.schemas.threat_intel import EnrichedIOC
from app.services.abuseipdb_service import check_abuseipdb
from app.services.virustotal_service import check_virustotal
from app.services.whois_service import check_whois


async def _enrich_network_ip(ip_addr: str) -> EnrichedIOC:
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


async def _enrich_network_domain(domain: str) -> EnrichedIOC:
    vt_res, whois_res = await asyncio.gather(
        check_virustotal(domain, "domain"),
        check_whois(domain),
    )
    score = 0
    if vt_res.malicious > 0:
        score += min(65, vt_res.malicious * 12)
    if whois_res.is_newly_registered:
        score += 25

    return EnrichedIOC(
        indicator=domain,
        indicator_type="domain",
        risk_score=min(100, score),
        virustotal=vt_res,
        whois=whois_res,
    )


async def enrich_pcap_indicators(
    extracted_ips: List[str],
    extracted_domains: List[str],
    limit: int = 5,
) -> List[EnrichedIOC]:
    ip_tasks = [_enrich_network_ip(ip) for ip in extracted_ips[:limit]]
    domain_tasks = [_enrich_network_domain(dom) for dom in extracted_domains[:limit]]
    if not ip_tasks and not domain_tasks:
        return []
    return list(await asyncio.gather(*ip_tasks, *domain_tasks))