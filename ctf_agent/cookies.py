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


_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_LOGIN_MARKERS = ("login", "signin", "sign-in", "sso")


def _login_like(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    path = urlsplit(text).path.lower() if "//" in text or text.startswith("/") else text.lower()
    if any(marker in path for marker in _LOGIN_MARKERS):
        return True
    return path == "/auth" or path.startswith("/auth/") or "/auth/" in path


class OriginCookieJar:
    def __init__(self) -> None:
        self._cookies: dict[tuple[str, str, int | None], dict[str, str]] = {}
        # Per-origin snapshot of the last session that was observed on a
        # successful (2xx, non-login) response.  A flash cookie or a session
        # clear on a login redirect must not permanently replace it.
        self._last_good: dict[tuple[str, str, int | None], dict[str, str]] = {}

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int | None]:
        parsed = urlsplit(url)
        scheme = (parsed.scheme or "").lower()
        default = {"http": 80, "https": 443}.get(scheme)
        return scheme, (parsed.hostname or "").lower(), parsed.port or default

    def observe(
        self,
        url: str,
        set_cookie_headers: list[str],
        *,
        status_code: int | None = None,
        location: str | None = None,
    ) -> bool:
        """Update the jar and return True when a last-known-good session was restored.

        A 302 to a login page often carries a one-shot "flash" session; a 401
        or 403 may clear the session.  Once a 2xx protected response has
        established a good snapshot, those responses must not replace it.
        """
        origin = self._origin(url)
        current = self._cookies.get(origin)
        login_like = _login_like(location or "") or _login_like(
            urlsplit(url).path or url
        )

        if status_code in _REDIRECT_STATUSES and login_like and current:
            good = self._last_good.get(origin)
            restored = False
            if good:
                self._cookies[origin] = dict(good)
                restored = True
            # Even without a snapshot, do not let a login redirect overwrite
            # the current session with a flash cookie.
            return restored

        if status_code in {401, 403} and current:
            good = self._last_good.get(origin)
            if good:
                self._cookies[origin] = dict(good)
                return True

        if not set_cookie_headers:
            # A 2xx response that used the current session (even without a new
            # Set-Cookie) is the best signal that the session is good.
            if (
                status_code is not None
                and 200 <= int(status_code) < 300
                and not login_like
                and current
            ):
                self._last_good[origin] = dict(current)
            return False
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
            return False

        if (
            status_code is not None
            and 200 <= int(status_code) < 300
            and not login_like
        ):
            self._last_good[origin] = dict(jar)
        return False

    def update_from_headers(
        self,
        url: str,
        set_cookie_headers: list[str],
        *,
        status_code: int | None = None,
        location: str | None = None,
    ) -> None:
        """Backward-compatible wrapper; prefer :meth:`observe`."""
        self.observe(
            url,
            set_cookie_headers,
            status_code=status_code,
            location=location,
        )

    def values(self, url: str) -> dict[str, str]:
        return dict(self._cookies.get(self._origin(url), {}))

    def header(self, url: str) -> str:
        values = self.values(url)
        return "; ".join(f"{name}={value}" for name, value in sorted(values.items()))

    def clear(self) -> None:
        self._cookies.clear()
        self._last_good.clear()

    def snapshot(self) -> dict[str, dict[str, str]]:
        return {
            f"{scheme}://{host}:{port}": dict(values)
            for (scheme, host, port), values in self._cookies.items()
        }


def get_jar(ctx: Any) -> OriginCookieJar | None:
    jar = getattr(ctx, "cookie_jar", None)
    return jar if isinstance(jar, OriginCookieJar) else None
