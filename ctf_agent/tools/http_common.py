"""Small shared helpers for the controlled HTTP tools.

The request loops stay in their tools; only the security-relevant helpers
(headers, origins, redirect statuses and cookie handling) are shared so that
``http.request``, ``http.probe_paths`` and ``http.download`` cannot drift.
"""
from __future__ import annotations

from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urlsplit


HOP_BY_HOP = {
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "upgrade",
    "keep-alive",
}

REDIRECT_STATUSES = {301, 302, 303, 307, 308}

CREDENTIAL_HEADERS = {
    "host",
    "authorization",
    "proxy-authorization",
    "cookie",
    "cookie2",
}


def checked_headers(raw: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, value in raw.items():
        name = str(key)
        text = str(value)
        if "\r" in name or "\n" in name or "\r" in text or "\n" in text:
            raise ValueError("header values must not contain CR/LF")
        if name.strip().lower() in HOP_BY_HOP:
            continue
        headers[name] = text
    return headers


def origin_of(url: str) -> tuple[str, str, int | None]:
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    default = {"http": 80, "https": 443}.get(scheme)
    return scheme, (parsed.hostname or "").lower(), parsed.port or default


def cookie_header(jar: Any | None, url: str, explicit: dict[str, str]) -> str | None:
    merged: dict[str, str] = {}
    if jar is not None:
        merged.update(jar.values(url))
    merged.update(explicit)
    if not merged:
        return None
    cookie = SimpleCookie()
    for key, value in merged.items():
        cookie[key] = value
    return cookie.output(header="", sep=";").strip()


def strip_credentials(headers: dict[str, str]) -> None:
    for name in list(headers):
        if name.lower() in CREDENTIAL_HEADERS:
            headers.pop(name, None)


def carry_set_cookie(cookies: dict[str, str], set_cookie_headers: list[str]) -> None:
    """Carry Set-Cookie values across a same-origin redirect."""
    try:
        cookie = SimpleCookie()
        for value in set_cookie_headers:
            cookie.load(value)
        for key, morsel in cookie.items():
            cookies[key] = morsel.value
    except Exception:
        pass
