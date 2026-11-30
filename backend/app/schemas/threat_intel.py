from typing import List, Optional
from pydantic import BaseModel


class VirusTotalResult(BaseModel):
    indicator: str
    indicator_type: str  # "ip", "domain", or "url"
    harmless: int = 0
    malicious: int = 0
    suspicious: int = 0
    undetected: int = 0
    flagged_vendors: List[str] = []
    error: Optional[str] = None


class AbuseIPDBResult(BaseModel):
    ip_address: str
    abuse_confidence_score: int = 0
    country_code: Optional[str] = None
    domain: Optional[str] = None
    isp: Optional[str] = None
    total_reports: int = 0
    is_public: bool = True
    error: Optional[str] = None


class WhoisResult(BaseModel):
    domain: str
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    age_in_days: Optional[int] = None
    registrant_country: Optional[str] = None
    is_newly_registered: bool = False  # True if age < 30 days
    error: Optional[str] = None


class SSLCertResult(BaseModel):
    hostname: str
    is_valid: bool = False
    issuer: Optional[str] = None
    subject: Optional[str] = None
    san_list: List[str] = []
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    is_self_signed: bool = False
    error: Optional[str] = None


class EnrichedIOC(BaseModel):
    indicator: str
    indicator_type: str
    risk_score: int = 0
    virustotal: Optional[VirusTotalResult] = None
    abuseipdb: Optional[AbuseIPDBResult] = None
    whois: Optional[WhoisResult] = None
    ssl_cert: Optional[SSLCertResult] = None