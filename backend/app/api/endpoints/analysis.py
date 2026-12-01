from typing import Optional
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from app.schemas.pcap import PcapAnalysisResponse
from app.schemas.phishing import PhishingAnalysisResponse
from app.services.llm_synthesis import generate_unified_synthesis

router = APIRouter(prefix="/api/analysis", tags=["Unified AI Synthesis"])


class SynthesisRequest(BaseModel):
    pcap_analysis: Optional[PcapAnalysisResponse] = None
    phishing_analysis: Optional[PhishingAnalysisResponse] = None


@router.post("/synthesize")
async def synthesize_incident(payload: SynthesisRequest):
    if not payload.pcap_analysis and not payload.phishing_analysis:
        raise HTTPException(
            status_code=400,
            detail="Provide at least 'pcap_analysis' or 'phishing_analysis' to synthesize.",
        )
    return await generate_unified_synthesis(payload.pcap_analysis, payload.phishing_analysis)