from fastapi import APIRouter, HTTPException
from app.schemas.phishing import PhishingAnalysisResponse, PhishingAnalyzeRequest
from app.services.email_auth import parse_email_authentication
from app.services.header_parser import parse_email_headers
from app.services.llm_phishing import evaluate_phishing_with_llm
from app.services.phishing_enrichment import enrich_phishing_indicators
from app.services.url_analyzer import extract_and_inspect_urls

router = APIRouter(prefix="/api/phishing", tags=["Phishing Sandbox"])


@router.post("/analyze", response_model=PhishingAnalysisResponse)
async def analyze_phishing(payload: PhishingAnalyzeRequest):
    has_headers = bool(payload.raw_headers and payload.raw_headers.strip())
    has_body = bool(payload.email_body and payload.email_body.strip())
    has_urls = bool(payload.target_urls)

    if not (has_headers or has_body or has_urls):
        raise HTTPException(
            status_code=400,
            detail="Provide at least one of 'raw_headers', 'email_body', or 'target_urls'.",
        )

    header_data = parse_email_headers(payload.raw_headers or "")
    auth_results = parse_email_authentication(payload.raw_headers or "")
    inspected_urls = await extract_and_inspect_urls(
        raw_headers=payload.raw_headers or "",
        email_body=payload.email_body or "",
        explicit_urls=payload.target_urls,
    )

    enriched_urls, origin_ip_enrichment, risk_score = await enrich_phishing_indicators(
        originating_ip=header_data.get("originating_ip"),
        inspected_urls=inspected_urls,
        is_spoofed=header_data.get("is_spoofed", False),
        auth_results=auth_results,
    )

    response = PhishingAnalysisResponse(
        sender=header_data.get("sender"),
        return_path=header_data.get("return_path"),
        reply_to=header_data.get("reply_to"),
        subject=header_data.get("subject"),
        originating_ip=header_data.get("originating_ip"),
        is_spoofed=header_data.get("is_spoofed", False),
        spoofing_reasons=header_data.get("spoofing_reasons", []),
        auth_results=auth_results,
        relay_hops=header_data.get("relay_hops", []),
        inspected_urls=enriched_urls,
        origin_ip_enrichment=origin_ip_enrichment,
        risk_score=risk_score,
    )

    llm_eval = await evaluate_phishing_with_llm(
        analysis=response,
        email_body=payload.email_body or "",
    )
    response.risk_score = llm_eval["risk_score"]
    response.attack_category = llm_eval["attack_category"]
    response.phishing_tactics_found = llm_eval["phishing_tactics_found"]

    return response