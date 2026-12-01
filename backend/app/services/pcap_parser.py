import asyncio
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Tuple
from scapy.all import DNS, DNSQR, ICMP, IP, Raw, TCP, UDP, rdpcap
from app.schemas.pcap import PcapAnalysisResponse, TopTalker
from app.services.anomaly_detector import detect_anomalies
from app.services.ioc_extractor import extract_iocs_from_packets
from app.services.enrichment_bridge import enrich_pcap_indicators
from app.services.llm_pcap import summarize_pcap_incident


def _extract_tls_sni_pyshark(filepath: str) -> List[str]:
    """Use PyShark/TShark to extract TLS Server Name Indication (SNI) hostnames."""
    sni_hosts = set()
    try:
        import pyshark
        cap = pyshark.FileCapture(
            filepath,
            display_filter="tls.handshake.extensions_server_name",
            keep_packets=False,
        )
        for pkt in cap:
            if hasattr(pkt, "tls") and hasattr(pkt.tls, "handshake_extensions_server_name"):
                sni_hosts.add(str(pkt.tls.handshake_extensions_server_name).lower())
        cap.close()
    except Exception:
        # Gracefully fall back if TShark is not in PATH or file has no TLS handshakes
        pass
    return sorted(sni_hosts)


def _sync_parse_pcap(filepath: str, original_filename: str) -> PcapAnalysisResponse:
    packets = rdpcap(filepath)
    total_packets = len(packets)

    if total_packets == 0:
        return PcapAnalysisResponse(
            filename=original_filename,
            total_packets=0,
            capture_duration_seconds=0.0,
            protocol_distribution={},
            top_talkers=[],
            anomalies=[],
            extracted_ips=[],
            extracted_domains=[],
        )

    timestamps = [float(pkt.time) for pkt in packets if hasattr(pkt, "time")]
    min_ts, max_ts = min(timestamps), max(timestamps)
    duration = round(max(0.0, max_ts - min_ts), 3)
    start_iso = datetime.fromtimestamp(min_ts, tz=timezone.utc).isoformat()
    end_iso = datetime.fromtimestamp(max_ts, tz=timezone.utc).isoformat()

    protocol_counts: Counter = Counter()
    talker_stats: Dict[Tuple[str, str], Dict[str, int]] = defaultdict(
        lambda: {"packets": 0, "bytes": 0}
    )

    for pkt in packets:
        pkt_len = len(pkt)
        if pkt.haslayer(DNS):
            protocol_counts["DNS"] += 1
        elif pkt.haslayer(TCP):
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
            if 443 in (sport, dport):
                protocol_counts["TLS"] += 1
            elif 80 in (sport, dport) or 8080 in (sport, dport):
                protocol_counts["HTTP"] += 1
            else:
                protocol_counts["TCP"] += 1
        elif pkt.haslayer(UDP):
            protocol_counts["UDP"] += 1
        elif pkt.haslayer(ICMP):
            protocol_counts["ICMP"] += 1
        else:
            protocol_counts["OTHER"] += 1

        if pkt.haslayer(IP):
            pair = (pkt[IP].src, pkt[IP].dst)
            talker_stats[pair]["packets"] += 1
            talker_stats[pair]["bytes"] += pkt_len

    sorted_talkers = sorted(
        talker_stats.items(), key=lambda item: item[1]["bytes"], reverse=True
    )[:10]

    top_talkers = [
        TopTalker(
            src_ip=src,
            dst_ip=dst,
            packet_count=stats["packets"],
            byte_count=stats["bytes"],
        )
        for (src, dst), stats in sorted_talkers
    ]

    tls_snis = _extract_tls_sni_pyshark(filepath)
    anomalies = detect_anomalies(packets)
    extracted_ips, extracted_domains = extract_iocs_from_packets(packets, extra_domains=tls_snis)

    return PcapAnalysisResponse(
        filename=original_filename,
        total_packets=total_packets,
        capture_duration_seconds=duration,
        start_time=start_iso,
        end_time=end_iso,
        protocol_distribution=dict(protocol_counts),
        top_talkers=top_talkers,
        anomalies=anomalies,
        extracted_ips=extracted_ips,
        extracted_domains=extracted_domains,
    )


async def analyze_pcap_file(filepath: str, original_filename: str) -> PcapAnalysisResponse:
    result = await asyncio.to_thread(_sync_parse_pcap, filepath, original_filename)
    result.enriched_iocs = await enrich_pcap_indicators(
        result.extracted_ips, result.extracted_domains
    )
    result.ai_summary = await summarize_pcap_incident(result)
    return result