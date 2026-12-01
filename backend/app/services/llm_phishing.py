import asyncio
import json
from typing import Any, Dict
from google import genai
from google.genai import types
from app.core.config import settings
from app.schemas.phishing import PhishingAnalysisResponse


def _eval_sync(prompt: str) -> Dict[str, Any]:
    client = genai.Client(api_key=settings.LLM_API_KEY)
    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
        ),
    )
    return json.loads(response.text)


async def evaluate_phishing_with_llm(
    analysis: PhishingAnalysisResponse,
    email_body: str,
) -> Dict[str, Any]:
    fallback = {
        "risk_score": analysis.risk_score,
        "attack_category": "Credential Phishing" if analysis.is_spoofed else "Suspicious Email",
        "phishing_tactics_found": analysis.spoofing_reasons or ["Automated heuristic evaluation"],
    }
    if not settings.LLM_API_KEY:
        return fallback

    prompt = (
        "Analyze this email telemetry and body for social engineering tactics (urgency triggers, "
        "credential harvesting, brand impersonation). Return ONLY valid JSON with keys: "
        "'risk_score' (integer 0-100), 'attack_category' (string), and "
        "'phishing_tactics_found' (list of short strings).\n\n"
        f"SENDER: {analysis.sender}\nRETURN-PATH: {analysis.return_path}\n"
        f"SUBJECT: {analysis.subject}\nAUTH: {analysis.auth_results}\n"
        f"URLS: {[u.final_url for u in analysis.inspected_urls]}\n"
        f"BASELINE_SCORE: {analysis.risk_score}\nBODY:\n{email_body[:2500]}"
    )

    try:
        data = await asyncio.to_thread(_eval_sync, prompt)
        llm_score = int(data.get("risk_score", analysis.risk_score))
        blended_score = max(analysis.risk_score, min(100, llm_score))
        return {
            "risk_score": blended_score,
            "attack_category": data.get("attack_category", fallback["attack_category"]),
            "phishing_tactics_found": data.get("phishing_tactics_found", fallback["phishing_tactics_found"]),
        }
    except Exception:
        return fallback