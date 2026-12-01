from pathlib import Path
from scapy.all import DNS, DNSQR, IP, TCP, UDP, wrpcap
from app.services.pcap_parser import _sync_parse_pcap


def test_benign_pcap_parsing(tmp_path: Path):
    pcap_file = tmp_path / "benign.pcap"
    packets = [
        IP(src="192.168.1.10", dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com")),
        IP(src="192.168.1.10", dst="93.184.216.34") / TCP(dport=443, flags="S"),
        IP(src="192.168.1.10", dst="93.184.216.34") / TCP(dport=80, flags="S"),
    ]
    wrpcap(str(pcap_file), packets)

    result = _sync_parse_pcap(str(pcap_file), "benign.pcap")
    assert result.total_packets == 3
    assert result.protocol_distribution["DNS"] == 1
    assert result.protocol_distribution["TLS"] == 1
    assert result.protocol_distribution["HTTP"] == 1
    assert len(result.anomalies) == 0
    assert "192.168.1.10" not in result.extracted_ips
    assert "8.8.8.8" in result.extracted_ips
    assert "example.com" in result.extracted_domains


def test_malicious_port_scan_and_dns_tunneling(tmp_path: Path):
    pcap_file = tmp_path / "attack.pcap"
    scan_packets = [
        IP(src="10.0.0.5", dst="45.33.32.156") / TCP(dport=port, flags="S")
        for port in range(20, 46)
    ]
    tunnel_qname = "a8f9c2e1b7d4091a2b3c4d5e6f7a8b9c.exfil-c2.xyz"
    dns_packet = IP(src="10.0.0.5", dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=tunnel_qname))

    wrpcap(str(pcap_file), scan_packets + [dns_packet])

    result = _sync_parse_pcap(str(pcap_file), "attack.pcap")
    rule_ids = {a.rule_id for a in result.anomalies}
    assert "NET-SCAN-001" in rule_ids
    assert "NET-DNS-003" in rule_ids