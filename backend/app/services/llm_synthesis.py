import asyncio
import json
from typing import Any, Dict, List, Optional
from google import genai
from app.core.config import settings
from app.schemas.pcap import PcapAnalysisResponse
from app.schemas.phishing import PhishingAnalysisResponse
from app.services.correlator import correlate_artifacts


def _build_firewall_rules(malicious_ips: List[str]) -> Dict[str, List[str]]:
    iptables = [f"iptables -A OUTPUT -d {ip} -j DROP" for ip in malicious_ips]
    cisco_acl = [f"access-list 101 deny ip any host {ip}" for ip in malicious_ips]
    return {
        "iptables": iptables or ["# No malicious public IPs flagged for blocking"],
        "cisco_acl": cisco_acl or ["! No malicious public IPs flagged for blocking"],
    }


def _synthesize_sync(prompt: str) -> str:
    client = genai.Client(api_key=settings.LLM_API_KEY)
    resp = client.models.generate_content(model="gemini-2.5-flash", contents=prompt)
    return resp.text or ""


async def generate_unified_synthesis(
    pcap_data: Optional[PcapAnalysisResponse],
    phishing_data: Optional[PhishingAnalysisResponse],
) -> Dict[str, Any]:
    correlation = correlate_artifacts(pcap_data, phishing_data)

    flagged_ips = set(correlation["matched_ips"])
    if pcap_data:
        for ioc in pcap_data.enriched_iocs:
            if ioc.indicator_type == "ip" and ioc.risk_score >= 30:
                flagged_ips.add(ioc.indicator)
    if phishing_data and phishing_data.origin_ip_enrichment:
        if phishing_data.origin_ip_enrichment.risk_score >= 30:
            flagged_ips.add(phishing_data.origin_ip_enrichment.indicator)

    sorted_ips = sorted(flagged_ips)
    firewall_rules = _build_firewall_rules(sorted_ips)

    if not settings.LLM_API_KEY:
        brief = (
            f"### SOC Executive Brief\n"
            f"**Correlation Status:** {correlation['correlation_summary']}\n"
            f"**Flagged IPs for Containment:** {', '.join(sorted_ips) or 'None'}"
        )
    else:
        prompt = (
            "You are a Lead SOC Incident Commander. Synthesize this investigation into a "
            "clear Markdown SOC Executive Brief with sections: '## Incident Overview', "
            "'## Cross-Vector Findings', and '## Recommended Containment Workflow'.\n\n"
            f"CORRELATION:\n{json.dumps(correlation, indent=2)}\n"
            f"PCAP_SUMMARY: {pcap_data.ai_summary if pcap_data else 'None'}\n"
            f"PHISHING_RISK: {phishing_data.risk_score if phishing_data else 'None'} "
            f"({phishing_data.attack_category if phishing_data else 'N/A'})"
        )
        try:
            brief = await asyncio.to_thread(_synthesize_sync, prompt)
        except Exception as exc:
            brief = f"### SOC Executive Brief\nAI synthesis fallback ({exc}). {correlation['correlation_summary']}"

    return {
        "executive_brief_markdown": brief,
        "correlation": correlation,
        "correlated_iocs": {
            "ips": sorted_ips,
            "domains": correlation["matched_domains"],
        },
        "firewall_remediation": firewall_rules,
    }