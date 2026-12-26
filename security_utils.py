from html import escape


def html_text(value) -> str:
    """Escape untrusted text before inserting it into HTML text content."""
    return escape(str(value), quote=True)
