import re
from email import policy
from email.parser import Parser
from typing import Dict

AUTH_TAG_REGEX = {
    "spf": re.compile(r"\bspf=(pass|fail|softfail|neutral|temperror|permerror|none)\b", re.IGNORECASE),
    "dkim": re.compile(r"\bdkim=(pass|fail|neutral|temperror|permerror|none)\b", re.IGNORECASE),
    "dmarc": re.compile(r"\bdmarc=(pass|fail|bestguesspass|none)\b", re.IGNORECASE),
}
RECEIVED_SPF_REGEX = re.compile(r"^\s*(pass|fail|softfail|neutral|none)\b", re.IGNORECASE)


def parse_email_authentication(raw_headers: str) -> Dict[str, str]:
    results = {"spf": "none", "dkim": "none", "dmarc": "none"}
    if not raw_headers.strip():
        return results

    msg = Parser(policy=policy.default).parsestr(raw_headers)
    auth_headers = " ".join(msg.get_all("Authentication-Results", []))

    for mechanism, pattern in AUTH_TAG_REGEX.items():
        match = pattern.search(auth_headers)
        if match:
            results[mechanism] = match.group(1).lower()

    # Fallback to Received-SPF header if Authentication-Results lacked spf=
    if results["spf"] == "none":
        for rec_spf in msg.get_all("Received-SPF", []):
            match = RECEIVED_SPF_REGEX.search(rec_spf)
            if match:
                results["spf"] = match.group(1).lower()
                break

    return results