import logging
from typing import Any, Dict, Optional
import httpx

logger = logging.getLogger("wirehook.http")

DEFAULT_TIMEOUT = httpx.Timeout(10.0, connect=5.0)
DEFAULT_HEADERS = {"User-Agent": "WireHook-AI-SOC-Workbench/1.0"}


async def safe_get(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    merged_headers = {**DEFAULT_HEADERS, **(headers or {})}
    try:
        async with httpx.AsyncClient(timeout=DEFAULT_TIMEOUT, follow_redirects=False) as client:
            response = await client.get(url, headers=merged_headers, params=params)
            if response.status_code == 429:
                logger.warning(f"Rate limit (429) hit for {url}")
                return {"_error": "Rate limit exceeded (HTTP 429)"}
            if response.status_code in (401, 403):
                logger.warning(f"Authentication error ({response.status_code}) for {url}")
                return {"_error": f"API key unauthorized (HTTP {response.status_code})"}
            if response.status_code == 404:
                return {"_error": "Indicator not found (HTTP 404)"}
            response.raise_for_status()
            return response.json()
    except httpx.TimeoutException:
        logger.warning(f"Request timed out after 10s: {url}")
        return {"_error": "Upstream API request timed out"}
    except httpx.HTTPError as exc:
        logger.warning(f"HTTP error querying {url}: {exc}")
        return {"_error": f"HTTP error: {str(exc)}"}