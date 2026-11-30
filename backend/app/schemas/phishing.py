from typing import Dict, List, Optional
from pydantic import BaseModel
from app.schemas.threat_intel import EnrichedIOC


class PhishingAnalyzeRequest(BaseModel):
    raw_headers: Optional[str] = None
    email_body: Optional[str] = None
    target_urls: List[str] = []


class RelayHop(BaseModel):
    hop_number: int
    from_host: Optional[str] = None
    by_host: Optional[str] = None
    ip_address: Optional[str] = None
    timestamp: Optional[str] = None


class URLInspectionResult(BaseModel):
    original_url: str
    final_url: str
    redirect_chain: List[str] = []
    is_shortened: bool = False
    has_suspicious_tld: bool = False
    enrichment: Optional[EnrichedIOC] = None


class PhishingAnalysisResponse(BaseModel):
    sender: Optional[str] = None
    return_path: Optional[str] = None
    reply_to: Optional[str] = None
    subject: Optional[str] = None
    originating_ip: Optional[str] = None
    is_spoofed: bool = False
    spoofing_reasons: List[str] = []
    auth_results: Dict[str, str]  # {"spf": "pass/fail/none", "dkim": "...", "dmarc": "..."}
    relay_hops: List[RelayHop] = []
    inspected_urls: List[URLInspectionResult] = []
    origin_ip_enrichment: Optional[EnrichedIOC] = None
    risk_score: int = 0
    attack_category: Optional[str] = None
    phishing_tactics_found: List[str] = []