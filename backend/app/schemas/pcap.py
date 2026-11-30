from typing import Dict, List, Optional
from pydantic import BaseModel
from app.schemas.threat_intel import EnrichedIOC


class TopTalker(BaseModel):
    src_ip: str
    dst_ip: str
    packet_count: int
    byte_count: int


class AnomalyAlert(BaseModel):
    rule_id: str
    title: str
    severity: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    description: str
    source_ip: Optional[str] = None
    target_ip: Optional[str] = None
    evidence: List[str] = []


class PcapAnalysisResponse(BaseModel):
    filename: str
    total_packets: int
    capture_duration_seconds: float
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    protocol_distribution: Dict[str, int]
    top_talkers: List[TopTalker]
    anomalies: List[AnomalyAlert]
    extracted_ips: List[str]
    extracted_domains: List[str]
    enriched_iocs: List[EnrichedIOC] = []
    ai_summary: Optional[str] = None