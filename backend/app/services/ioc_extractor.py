import ipaddress
from typing import List, Optional, Tuple
from scapy.all import DNS, DNSQR, IP, PacketList


def _is_routable_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_global and not ip_obj.is_multicast
    except ValueError:
        return False


def extract_iocs_from_packets(
    packets: PacketList,
    extra_domains: Optional[List[str]] = None,
) -> Tuple[List[str], List[str]]:
    public_ips = set()
    domains = set(extra_domains or [])

    for pkt in packets:
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            if _is_routable_public_ip(src_ip):
                public_ips.add(src_ip)
            if _is_routable_public_ip(dst_ip):
                public_ips.add(dst_ip)

        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
            qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".").lower()
            if "." in qname and not qname.endswith(".local") and not qname.endswith(".arpa"):
                domains.add(qname)

    return sorted(public_ips), sorted(domains)