REQUIRED_GOOGLE_AUTH_SETTINGS = (
    "redirect_uri",
    "cookie_secret",
    "client_id",
    "client_secret",
    "server_metadata_url",
)


def google_auth_configured(settings) -> bool:
    """Return True only when all required Google OIDC settings are present."""
    if not hasattr(settings, "get"):
        return False
    return all(bool(settings.get(name)) for name in REQUIRED_GOOGLE_AUTH_SETTINGS)


def verified_google_identity(user) -> tuple[bool, str]:
    """
    Accept only a Google OIDC identity with a subject, email and
    email_verified=true. The Google provider itself is pinned in Streamlit
    secrets via Google's OIDC discovery URL.
    """
    if not hasattr(user, "get"):
        return False, ""

    email = str(user.get("email") or "").strip().lower()
    subject = str(user.get("sub") or "").strip()
    verified_value = user.get("email_verified", False)
    email_verified = verified_value is True or str(verified_value).strip().lower() == "true"

    if not email or not subject or not email_verified:
        return False, email
    return True, email
