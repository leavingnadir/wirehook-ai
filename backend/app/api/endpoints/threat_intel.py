import asyncio
from urllib.parse import urlparse
from fastapi import APIRouter, Query
from app.schemas.threat_intel import EnrichedIOC
from app.services.abuseipdb_service import check_abuseipdb
from app.services.ssl_inspector import inspect_ssl_cert
from app.services.virustotal_service import check_virustotal
from app.services.whois_service import check_whois

router = APIRouter(prefix="/api/threat", tags=["Threat Intelligence"])


@router.get("/lookup", response_model=EnrichedIOC)
async def lookup_indicator(
    indicator: str = Query(..., min_length=3),
    indicator_type: str = Query("ip", pattern="^(ip|domain|url)$"),
):
    target = indicator.strip()
    hostname = (urlparse(target).hostname or target) if indicator_type == "url" else target

    vt_task = check_virustotal(target, indicator_type)
    abuse_task = check_abuseipdb(target) if indicator_type == "ip" else asyncio.sleep(0, result=None)
    whois_task = check_whois(hostname) if indicator_type in ("domain", "url") else asyncio.sleep(0, result=None)
    ssl_task = inspect_ssl_cert(hostname) if indicator_type in ("domain", "url") else asyncio.sleep(0, result=None)

    vt_res, abuse_res, whois_res, ssl_res = await asyncio.gather(
        vt_task, abuse_task, whois_task, ssl_task
    )

    score = 0
    if vt_res and vt_res.malicious > 0:
        score += min(55, vt_res.malicious * 11)
    if abuse_res and abuse_res.abuse_confidence_score > 0:
        score += int(abuse_res.abuse_confidence_score * 0.45)
    if whois_res and whois_res.is_newly_registered:
        score += 20
    if ssl_res and not ssl_res.is_valid:
        score += 15

    return EnrichedIOC(
        indicator=target,
        indicator_type=indicator_type,
        risk_score=min(100, score),
        virustotal=vt_res,
        abuseipdb=abuse_res,
        whois=whois_res,
        ssl_cert=ssl_res,
    )