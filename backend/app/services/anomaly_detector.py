import math
import re
from collections import Counter, defaultdict
from typing import Dict, List, Tuple
from scapy.all import DNS, DNSQR, IP, Raw, TCP, PacketList
from app.schemas.pcap import AnomalyAlert

CREDENTIAL_REGEX = re.compile(
    rb"(Authorization:\s*Basic\s+[A-Za-z0-9+/=]+|(?:USER|PASS)\s+\S+|(?:password|passwd|pwd)=[^&\s]+)",
    re.IGNORECASE,
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def detect_anomalies(packets: PacketList) -> List[AnomalyAlert]:
    alerts: List[AnomalyAlert] = []

    # Trackers
    port_probes: Dict[Tuple[str, str], List[Tuple[float, int]]] = defaultdict(list)
    flow_timestamps: Dict[Tuple[str, str], List[float]] = defaultdict(list)
    dns_suspicious: Dict[str, List[str]] = defaultdict(list)
    cleartext_hits: List[Tuple[str, str, int, str]] = []

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        ts = float(pkt.time)

        if pkt.haslayer(TCP):
            dport = pkt[TCP].dport
            flags = int(pkt[TCP].flags)
            # SYN scan or connection attempts
            if flags & 0x02:
                port_probes[(src_ip, dst_ip)].append((ts, dport))
                flow_timestamps[(src_ip, dst_ip)].append(ts)

            if pkt.haslayer(Raw) and dport in (21, 80, 110, 143, 8080):
                payload = bytes(pkt[Raw].load)
                match = CREDENTIAL_REGEX.search(payload)
                if match:
                    snippet = match.group(0).decode("utf-8", errors="replace")[:60]
                    cleartext_hits.append((src_ip, dst_ip, dport, snippet))

        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
            qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
            labels = qname.split(".")
            if len(labels) >= 3:
                subdomain = labels[0]
                entropy = _shannon_entropy(subdomain)
                if len(subdomain) >= 20 and entropy > 3.8:
                    dns_suspicious[src_ip].append(f"{qname} (H={entropy:.2f})")

    # 1. Evaluate Port Scans (>20 unique ports within 60s)
    for (src_ip, dst_ip), events in port_probes.items():
        events.sort(key=lambda x: x[0])
        unique_ports = sorted({port for _, port in events})
        if len(unique_ports) > 20:
            duration = events[-1][0] - events[0][0]
            if duration <= 60.0 or len(unique_ports) > 50:
                sample_ports = ", ".join(str(p) for p in unique_ports[:10])
                alerts.append(
                    AnomalyAlert(
                        rule_id="NET-SCAN-001",
                        title="Network Port Scan Detected",
                        severity="HIGH",
                        description=f"Source {src_ip} probed {len(unique_ports)} distinct ports on {dst_ip}.",
                        source_ip=src_ip,
                        target_ip=dst_ip,
                        evidence=[f"Sample ports: {sample_ports}"],
                    )
                )

    # 2. Evaluate C2 Periodic Beaconing (low inter-arrival jitter)
    for (src_ip, dst_ip), times in flow_timestamps.items():
        if len(times) >= 6:
            times.sort()
            deltas = [times[i + 1] - times[i] for i in range(len(times) - 1) if (times[i + 1] - times[i]) > 0.5]
            if len(deltas) >= 5:
                mean_delta = sum(deltas) / len(deltas)
                variance = sum((d - mean_delta) ** 2 for d in deltas) / len(deltas)
                std_dev = math.sqrt(variance)
                cv = std_dev / mean_delta if mean_delta > 0 else 1.0
                if cv < 0.15:
                    alerts.append(
                        AnomalyAlert(
                            rule_id="NET-C2-002",
                            title="Periodic C2 Beaconing Pattern",
                            severity="HIGH",
                            description=f"Regular callback interval (~{mean_delta:.2f}s, jitter CV={cv:.2f}) from {src_ip} to {dst_ip}.",
                            source_ip=src_ip,
                            target_ip=dst_ip,
                            evidence=[f"Observed {len(times)} periodic SYN intervals"],
                        )
                    )

    # 3. Evaluate DNS Tunneling
    for src_ip, queries in dns_suspicious.items():
        unique_queries = sorted(set(queries))
        alerts.append(
            AnomalyAlert(
                rule_id="NET-DNS-003",
                title="High-Entropy DNS Tunneling Suspected",
                severity="CRITICAL",
                description=f"Host {src_ip} issued {len(unique_queries)} high-entropy DNS subdomain queries indicative of data exfiltration.",
                source_ip=src_ip,
                evidence=unique_queries[:5],
            )
        )

    # 4. Evaluate Cleartext Credentials
    for src_ip, dst_ip, dport, snippet in cleartext_hits[:5]:
        alerts.append(
            AnomalyAlert(
                rule_id="NET-CRED-004",
                title="Cleartext Credential Transmission",
                severity="CRITICAL",
                description=f"Unencrypted authentication material detected from {src_ip} to {dst_ip}:{dport}.",
                source_ip=src_ip,
                target_ip=dst_ip,
                evidence=[f"Matched pattern on port {dport}: {snippet[:20]}***"],
            )
        )

    return alerts