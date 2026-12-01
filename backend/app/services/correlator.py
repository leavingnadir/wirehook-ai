from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from app.schemas.pcap import PcapAnalysisResponse
from app.schemas.phishing import PhishingAnalysisResponse


def correlate_artifacts(
    pcap_data: Optional[PcapAnalysisResponse],
    phishing_data: Optional[PhishingAnalysisResponse],
) -> Dict[str, Any]:
    if not pcap_data or not phishing_data:
        return {
            "is_correlated": False,
            "alert_code": None,
            "matched_ips": [],
            "matched_domains": [],
            "correlation_summary": "Single-vector investigation (provide both PCAP and Phishing data for cross-correlation).",
        }

    pcap_ips = set(pcap_data.extracted_ips)
    pcap_domains = {d.lower() for d in pcap_data.extracted_domains}

    email_ips = set()
    if phishing_data.originating_ip:
        email_ips.add(phishing_data.originating_ip)
    for hop in phishing_data.relay_hops:
        if hop.ip_address:
            email_ips.add(hop.ip_address)

    email_domains = set()
    for url_item in phishing_data.inspected_urls:
        for u in (url_item.original_url, url_item.final_url):
            host = (urlparse(u).hostname or "").lower()
            if host:
                email_domains.add(host)

    matched_ips = sorted(pcap_ips.intersection(email_ips))
    matched_domains = sorted(
        d for d in pcap_domains
        if any(d == ed or d.endswith(f".{ed}") or ed.endswith(f".{d}") for ed in email_domains)
    )

    is_correlated = len(matched_ips) > 0 or len(matched_domains) > 0
    return {
        "is_correlated": is_correlated,
        "alert_code": "CORRELATED_EMAIL_NETWORK_ATTACK" if is_correlated else None,
        "matched_ips": matched_ips,
        "matched_domains": matched_domains,
        "correlation_summary": (
            f"CRITICAL: Multi-vector match detected across email and network capture "
            f"(IPs: {matched_ips}, Domains: {matched_domains})."
            if is_correlated
            else "No direct IOC overlap detected between email indicators and PCAP traffic."
        ),
    }