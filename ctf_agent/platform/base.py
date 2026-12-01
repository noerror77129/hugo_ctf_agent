"""Shared platform helpers."""
from __future__ import annotations

from urllib.parse import urlsplit


def normalize_addr(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        return text
    return f"http://{text}"


def challenge_code_from_run(challenge_id: str) -> str:
    return str(challenge_id)


def platform_host_port(base_url: str) -> set[str]:
    parsed = urlsplit(base_url)
    if not parsed.hostname:
        return set()
    host = parsed.hostname.lower().rstrip(".")
    default = 443 if parsed.scheme == "https" else 80
    port = parsed.port or default
    # Reserve the exact platform endpoint (host:port), not the whole host:
    # a target may legitimately share a loopback host on a different port.
    return {f"{host}:{port}"}


def platform_session_key(platform: object | None) -> str:
    """Return a non-secret fingerprint identifying the platform account/session."""
    if platform is None:
        return ""
    value = getattr(platform, "session_key", "")
    return str(value or "").strip()
