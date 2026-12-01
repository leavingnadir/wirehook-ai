import asyncio
from app.services.email_auth import parse_email_authentication
from app.services.header_parser import parse_email_headers
from app.services.url_analyzer import extract_and_inspect_urls

SAMPLE_SPOOFED_HEADERS = """Received: from mx.victim.org (10.0.0.2) by mail.victim.org; Tue, 01 Dec 2026 19:05:00 +0000
Received: from relay.evil-login.xyz (45.33.32.156) by mx.victim.org; Tue, 01 Dec 2026 19:04:55 +0000
From: Security Team <security@paypal.com>
Return-Path: <bounce@evil-login.xyz>
Reply-To: <support@harvest-creds.top>
Subject: Urgent Account Verification
Authentication-Results: mx.victim.org; spf=fail; dkim=fail; dmarc=fail
"""


def test_spoofed_header_and_relay_extraction():
    parsed = parse_email_headers(SAMPLE_SPOOFED_HEADERS)
    assert parsed["is_spoofed"] is True
    assert len(parsed["spoofing_reasons"]) == 2
    assert parsed["originating_ip"] == "45.33.32.156"
    assert len(parsed["relay_hops"]) == 2
    assert parsed["relay_hops"][0].ip_address == "45.33.32.156"


def test_spf_dkim_dmarc_failure_parsing():
    auth = parse_email_authentication(SAMPLE_SPOOFED_HEADERS)
    assert auth["spf"] == "fail"
    assert auth["dkim"] == "fail"
    assert auth["dmarc"] == "fail"


def test_url_extraction_and_suspicious_tld():
    body = "Please verify your account immediately at http://verify-session.xyz/login"
    urls = asyncio.run(extract_and_inspect_urls("", body, []))
    assert len(urls) == 1
    assert urls[0].original_url == "http://verify-session.xyz/login"
    assert urls[0].has_suspicious_tld is True