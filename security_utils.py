import base64
import json
import unicodedata
from html import escape


def html_text(value) -> str:
    """Escape untrusted text before inserting it into HTML text content."""
    return escape(str(value), quote=True)


def is_supabase_service_key(value) -> bool:
    """Accept a current Supabase secret key or a legacy service_role JWT only."""
    token = str(value or "").strip()
    if not token or any(char.isspace() for char in token):
        return False

    # Current Supabase secret keys are opaque and use this distinct prefix.
    if token.startswith("sb_secret_"):
        return len(token) >= 32

    # Legacy service_role keys are JWTs. Decode only the role claim here;
    # Supabase still validates the key cryptographically when the request is made.
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        return False
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except (ValueError, UnicodeError, json.JSONDecodeError):
        return False
    return isinstance(claims, dict) and claims.get("role") == "service_role"


def safe_display_filename(value, max_length: int = 120) -> str:
    """Reduce an untrusted upload filename to a safe, single-line display label."""
    raw = str(value or "").replace("\\", "/")
    name = raw.rsplit("/", 1)[-1].strip()
    name = "".join(
        char for char in name
        if char.isprintable() and unicodedata.category(char) not in {"Cc", "Cf", "Cs"}
    )
    name = name.strip()
    return name[:max_length] or "uploaded file"
