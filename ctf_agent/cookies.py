"""Per-run origin cookie jar for the structured HTTP tool.

This mirrors the useful part of ``requests.Session`` / curl's cookie jar
without giving the model arbitrary target-side script execution.  Cookies are
scoped by origin and never forwarded to a different origin.  The jar lives in
memory for one run; after a process restart the agent must re-authenticate.
"""
from __future__ import annotations

from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urlsplit


class OriginCookieJar:
    def __init__(self) -> None:
        self._cookies: dict[tuple[str, str, int | None], dict[str, str]] = {}

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int | None]:
        parsed = urlsplit(url)
        scheme = (parsed.scheme or "").lower()
        default = {"http": 80, "https": 443}.get(scheme)
        return scheme, (parsed.hostname or "").lower(), parsed.port or default

    def update_from_headers(
        self,
        url: str,
        set_cookie_headers: list[str],
        *,
        status_code: int | None = None,
        location: str | None = None,
    ) -> None:
        if not set_cookie_headers:
            return
        origin = self._origin(url)
        # A 302 to /login often carries a one-shot "flash" session.  If we
        # already have an authenticated session for this origin, do not let
        # that flash cookie clobber the last-known-good session.
        if (
            status_code in {301, 302, 303, 307, 308}
            and location
            and "/login" in str(location)
            and self._cookies.get(origin)
        ):
            return
        jar = self._cookies.setdefault(origin, {})
        for raw in set_cookie_headers:
            cookie = SimpleCookie()
            try:
                cookie.load(raw)
            except Exception:
                continue
            for name, morsel in cookie.items():
                try:
                    max_age = morsel["max-age"]
                except KeyError:
                    max_age = ""
                if str(max_age).strip() == "0":
                    jar.pop(name, None)
                else:
                    jar[name] = morsel.value
        if not jar:
            self._cookies.pop(origin, None)

    def values(self, url: str) -> dict[str, str]:
        return dict(self._cookies.get(self._origin(url), {}))

    def header(self, url: str) -> str:
        values = self.values(url)
        return "; ".join(f"{name}={value}" for name, value in sorted(values.items()))

    def clear(self) -> None:
        self._cookies.clear()

    def snapshot(self) -> dict[str, dict[str, str]]:
        return {
            f"{scheme}://{host}:{port}": dict(values)
            for (scheme, host, port), values in self._cookies.items()
        }


def get_jar(ctx: Any) -> OriginCookieJar | None:
    jar = getattr(ctx, "cookie_jar", None)
    return jar if isinstance(jar, OriginCookieJar) else None
