import base64
from app.core.config import settings
from app.schemas.threat_intel import VirusTotalResult
from app.services.http_client import safe_get

VT_BASE_URL = "https://www.virustotal.com/api/v3"


def _encode_url_id(target_url: str) -> str:
    return base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("utf-8").rstrip("=")


async def check_virustotal(indicator: str, indicator_type: str) -> VirusTotalResult:
    if not settings.VIRUSTOTAL_API_KEY:
        return VirusTotalResult(
            indicator=indicator,
            indicator_type=indicator_type,
            error="VIRUSTOTAL_API_KEY not configured",
        )

    if indicator_type == "ip":
        endpoint = f"{VT_BASE_URL}/ip_addresses/{indicator}"
    elif indicator_type == "domain":
        endpoint = f"{VT_BASE_URL}/domains/{indicator}"
    elif indicator_type == "url":
        endpoint = f"{VT_BASE_URL}/urls/{_encode_url_id(indicator)}"
    else:
        return VirusTotalResult(
            indicator=indicator,
            indicator_type=indicator_type,
            error=f"Unsupported indicator type: {indicator_type}",
        )

    data = await safe_get(endpoint, headers={"x-apikey": settings.VIRUSTOTAL_API_KEY})
    if "_error" in data:
        return VirusTotalResult(
            indicator=indicator,
            indicator_type=indicator_type,
            error=data["_error"],
        )

    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {})

    flagged = [
        vendor
        for vendor, detail in results.items()
        if detail.get("category") in ("malicious", "suspicious")
    ][:10]

    return VirusTotalResult(
        indicator=indicator,
        indicator_type=indicator_type,
        harmless=stats.get("harmless", 0),
        malicious=stats.get("malicious", 0),
        suspicious=stats.get("suspicious", 0),
        undetected=stats.get("undetected", 0),
        flagged_vendors=flagged,
    )