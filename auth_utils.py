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


def _normalise_email(value) -> str:
    """Return a normalised email string, or an empty string for invalid input."""
    email = str(value or "").strip().lower()
    if not email or "@" not in email or email.startswith("@") or email.endswith("@"):
        return ""
    return email


def access_control_configured(settings) -> bool:
    """
    Require an owner email and a list-valued approved-user allowlist.
    An omitted allowlist is treated as empty, so the owner can be the only user.
    """
    if not hasattr(settings, "get"):
        return False
    owner_email = _normalise_email(settings.get("owner_email"))
    approved_emails = settings.get("allowed_emails", [])
    return bool(owner_email) and isinstance(approved_emails, (list, tuple))


def access_role_for_email(email, settings):
    """
    Return 'owner', 'user', or None. Owner matching takes precedence.
    Unlisted accounts are denied; no automatic registration is performed.
    """
    if not access_control_configured(settings):
        return None

    candidate = _normalise_email(email)
    if not candidate:
        return None

    owner_email = _normalise_email(settings.get("owner_email"))
    if candidate == owner_email:
        return "owner"

    approved_emails = set()
    for item in settings.get("allowed_emails", []):
        normalised = _normalise_email(item)
        if normalised:
            approved_emails.add(normalised)
    if candidate in approved_emails:
        return "user"

    # Public beta access is opt-in. It still requires a verified Google OIDC identity.
    if settings.get("public_registration") is True:
        return "user"
    return None


def approved_email_list(settings) -> list[str]:
    """Return unique, normalised approved users for the owner control page."""
    if not access_control_configured(settings):
        return []
    owner_email = _normalise_email(settings.get("owner_email"))
    emails = []
    for item in settings.get("allowed_emails", []):
        email = _normalise_email(item)
        if email and email != owner_email and email not in emails:
            emails.append(email)
    return emails


def unlimited_access_for_role(role) -> bool:
    """The designated owner is exempt from all per-user investigation quotas."""
    return role == "owner"
