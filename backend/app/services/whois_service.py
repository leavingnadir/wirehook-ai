import asyncio
from datetime import datetime, timezone
import whois
from app.schemas.threat_intel import WhoisResult


def _normalize_date(raw_date) -> datetime | None:
    if isinstance(raw_date, list):
        raw_date = raw_date[0] if raw_date else None
    if isinstance(raw_date, datetime):
        return raw_date if raw_date.tzinfo else raw_date.replace(tzinfo=timezone.utc)
    if isinstance(raw_date, str):
        try:
            parsed = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _sync_whois_lookup(domain: str) -> WhoisResult:
    try:
        record = whois.whois(domain)
        created = _normalize_date(record.creation_date)
        age_days = None
        is_new = False
        if created:
            age_days = max(0, (datetime.now(timezone.utc) - created).days)
            is_new = age_days < 30

        registrar = record.registrar[0] if isinstance(record.registrar, list) else record.registrar
        country = record.country[0] if isinstance(record.country, list) else record.country

        return WhoisResult(
            domain=domain,
            registrar=registrar,
            creation_date=created.isoformat() if created else None,
            age_in_days=age_days,
            registrant_country=country,
            is_newly_registered=is_new,
        )
    except Exception as exc:
        return WhoisResult(domain=domain, error=f"WHOIS lookup failed: {str(exc)}")


async def check_whois(domain: str) -> WhoisResult:
    return await asyncio.to_thread(_sync_whois_lookup, domain)