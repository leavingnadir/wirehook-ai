import logging
import os
import re

logger = logging.getLogger("wirehook.security")


def defang_url(url: str) -> str:
    """Convert active URLs into safe, non-clickable IOC strings (http -> hxxp, . -> [.])."""
    if not url:
        return url
    defanged = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    parts = defanged.split("://", 1)
    if len(parts) == 2:
        scheme, rest = parts
        host_and_path = rest.split("/", 1)
        host = host_and_path[0].replace(".", "[.]")
        path = f"/{host_and_path[1]}" if len(host_and_path) == 2 else ""
        return f"{scheme}://{host}{path}"
    return defanged.replace(".", "[.]")


def cleanup_temp_file(filepath: str) -> None:
    """Safely delete temporary uploaded PCAP files after analysis completes."""
    try:
        if filepath and os.path.exists(filepath):
            os.remove(filepath)
            logger.info(f"Cleaned up temporary capture file: {filepath}")
    except OSError as exc:
        logger.warning(f"Failed to delete temporary capture file {filepath}: {exc}")