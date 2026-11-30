import ipaddress
from app.core.config import settings
from app.schemas.threat_intel import AbuseIPDBResult
from app.services.http_client import safe_get

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


def is_public_ipv4(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_global
    except ValueError:
        return False


async def check_abuseipdb(ip_address: str) -> AbuseIPDBResult:
    if not is_public_ipv4(ip_address):
        return AbuseIPDBResult(
            ip_address=ip_address,
            is_public=False,
            error="Private/non-routable IP bypassed",
        )

    if not settings.ABUSEIPDB_API_KEY:
        return AbuseIPDBResult(
            ip_address=ip_address,
            error="ABUSEIPDB_API_KEY not configured",
        )

    headers = {
        "Key": settings.ABUSEIPDB_API_KEY,
        "Accept": "application/json",
    }
    params = {"ipAddress": ip_address, "maxAgeInDays": 90}

    data = await safe_get(ABUSEIPDB_CHECK_URL, headers=headers, params=params)
    if "_error" in data:
        return AbuseIPDBResult(ip_address=ip_address, error=data["_error"])

    record = data.get("data", {})
    return AbuseIPDBResult(
        ip_address=ip_address,
        abuse_confidence_score=record.get("abuseConfidenceScore", 0),
        country_code=record.get("countryCode"),
        domain=record.get("domain"),
        isp=record.get("isp"),
        total_reports=record.get("totalReports", 0),
        is_public=record.get("isPublic", True),
    )