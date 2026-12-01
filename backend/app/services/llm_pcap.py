import asyncio
import json
from google import genai
from app.core.config import settings
from app.schemas.pcap import PcapAnalysisResponse


def _generate_sync(prompt: str) -> str:
    client = genai.Client(api_key=settings.LLM_API_KEY)
    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=prompt,
    )
    return response.text or ""


async def summarize_pcap_incident(pcap: PcapAnalysisResponse) -> str:
    if not settings.LLM_API_KEY:
        return (
            f"Capture '{pcap.filename}' contains {pcap.total_packets} packets over "
            f"{pcap.capture_duration_seconds}s with {len(pcap.anomalies)} anomaly alert(s)."
        )

    context = {
        "filename": pcap.filename,
        "total_packets": pcap.total_packets,
        "duration_seconds": pcap.capture_duration_seconds,
        "protocols": pcap.protocol_distribution,
        "top_talkers": [t.model_dump() for t in pcap.top_talkers[:5]],
        "anomalies": [a.model_dump() for a in pcap.anomalies],
        "enriched_iocs": [
            {"indicator": i.indicator, "type": i.indicator_type, "risk_score": i.risk_score}
            for i in pcap.enriched_iocs
        ],
    }

    prompt = (
        "You are a Tier-3 SOC Analyst. Write a concise 3-paragraph executive summary "
        "explaining this packet capture in plain English: (1) Traffic overview, "
        "(2) Detected anomalies & malicious indicators, (3) Immediate containment advice.\n\n"
        f"PCAP TELEMETRY:\n{json.dumps(context, indent=2)}"
    )

    try:
        return await asyncio.to_thread(_generate_sync, prompt)
    except Exception as exc:
        return f"AI summary unavailable ({exc}). Detected {len(pcap.anomalies)} network anomalies."