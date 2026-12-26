"""Small redaction helpers: WEM never prints secrets or credentials."""
import re
from typing import Iterable, Optional

_AUTH_RE = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)\S+")
_BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{6,}")
_SECRET_QUERY_RE = re.compile(r"(?i)([?&](?:token|key|secret|password|passwd|auth)=)[^&\s]+")


def redact_text(text: str, sentinels: Optional[Iterable[str]] = None) -> str:
    """Remove obvious credentials and any explicitly supplied sentinels."""
    if not isinstance(text, str):
        return ""
    out = _AUTH_RE.sub(lambda m: m.group(1) + "<redacted>", text)
    out = _BEARER_RE.sub(lambda m: m.group(1) + "<redacted>", out)
    out = _SECRET_QUERY_RE.sub(lambda m: m.group(1) + "<redacted>", out)
    if sentinels:
        for value in sentinels:
            if value:
                out = out.replace(value, "<redacted>")
    return out


def safe_label(path: str) -> str:
    """Return a non-sensitive label for messages (never a full path)."""
    if not path:
        return "input"
    name = str(path).replace("\\", "/").rstrip("/").split("/")[-1]
    return name or "input"
