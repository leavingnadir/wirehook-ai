import ipaddress
import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from typing import Any, Dict, List, Optional
from app.schemas.phishing import RelayHop

IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FROM_HOST_REGEX = re.compile(r"from\s+([^\s\(\);]+)", re.IGNORECASE)
BY_HOST_REGEX = re.compile(r"by\s+([^\s\(\);]+)", re.IGNORECASE)


def _extract_domain(address: str) -> Optional[str]:
    _, email_addr = parseaddr(address or "")
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].strip().lower()
    return None


def _first_public_ip(text: str) -> Optional[str]:
    for candidate in IPV4_REGEX.findall(text or ""):
        try:
            ip_obj = ipaddress.ip_address(candidate)
            if ip_obj.is_global:
                return candidate
        except ValueError:
            continue
    return None


def parse_email_headers(raw_headers: str) -> Dict[str, Any]:
    if not raw_headers.strip():
        return {
            "sender": None,
            "return_path": None,
            "reply_to": None,
            "subject": None,
            "originating_ip": None,
            "is_spoofed": False,
            "spoofing_reasons": [],
            "relay_hops": [],
        }

    msg = Parser(policy=policy.default).parsestr(raw_headers)
    sender = str(msg.get("From", "")).strip() or None
    return_path = str(msg.get("Return-Path", "")).strip() or None
    reply_to = str(msg.get("Reply-To", "")).strip() or None
    subject = str(msg.get("Subject", "")).strip() or None
    x_orig_ip = _first_public_ip(str(msg.get("X-Originating-IP", "")))

    # Received headers appear newest-first; reverse for chronological relay order
    raw_received = list(reversed(msg.get_all("Received", [])))
    relay_hops: List[RelayHop] = []
    first_hop_ip: Optional[str] = None

    for idx, hop_str in enumerate(raw_received, start=1):
        from_match = FROM_HOST_REGEX.search(hop_str)
        by_match = BY_HOST_REGEX.search(hop_str)
        hop_ip = _first_public_ip(hop_str)
        if hop_ip and not first_hop_ip:
            first_hop_ip = hop_ip

        timestamp = hop_str.split(";")[-1].strip() if ";" in hop_str else None
        relay_hops.append(
            RelayHop(
                hop_number=idx,
                from_host=from_match.group(1) if from_match else None,
                by_host=by_match.group(1) if by_match else None,
                ip_address=hop_ip,
                timestamp=timestamp,
            )
        )

    originating_ip = x_orig_ip or first_hop_ip

    # Spoofing heuristics
    spoofing_reasons: List[str] = []
    from_domain = _extract_domain(sender or "")
    return_domain = _extract_domain(return_path or "")
    reply_domain = _extract_domain(reply_to or "")

    if from_domain and return_domain and from_domain != return_domain:
        spoofing_reasons.append(
            f"From domain ({from_domain}) does not match Return-Path domain ({return_domain})."
        )
    if from_domain and reply_domain and from_domain != reply_domain:
        spoofing_reasons.append(
            f"From domain ({from_domain}) differs from Reply-To domain ({reply_domain})."
        )

    return {
        "sender": sender,
        "return_path": return_path,
        "reply_to": reply_to,
        "subject": subject,
        "originating_ip": originating_ip,
        "is_spoofed": len(spoofing_reasons) > 0,
        "spoofing_reasons": spoofing_reasons,
        "relay_hops": relay_hops,
    }