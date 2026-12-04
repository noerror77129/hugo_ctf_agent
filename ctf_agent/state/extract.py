"""Deterministic surface extraction for the derived world state.

The extractors are deliberately conservative and dependency-free.  They turn
already-collected observations (HTML/JS/JSON/text, HTTP metadata) into
structured *hints* for the model.  They do not send requests, do not infer
exploitability, and never produce a flag candidate.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Iterable
from urllib.parse import parse_qsl, urljoin, urlsplit

MAX_URLS = 80
MAX_PATHS = 60
MAX_HOSTS = 40
MAX_FORMS = 30
MAX_PARAMS = 40
MAX_JS = 60

_URL_RE = re.compile(r"https?://[^\s\"'<>()\\]+", re.I)
_HOST_PORT_RE = re.compile(
    r"\b((?:\d{1,3}\.){3}\d{1,3}|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?::(\d{1,5}))\b"
)
_PATH_RE = re.compile(r"(?<![\w:/.<-])(/[A-Za-z0-9_./?=&%:@!~+-]{2,})")
_JS_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|XMLHttpRequest\.open|\.open)\s*\(\s*['"`]([^'"`\s]+)""",
    re.I,
)
_JS_URL_RE = re.compile(r"""['"`](/[A-Za-z0-9_./?=&%:@!~+-]{2,})['"`]""")
_JS_CONFIG_RE = re.compile(
    r"""(?:url|endpoint|api|action|baseURL|base_url)\s*[:=]\s*['"`]([^'"`\s]{2,240})['"`]""",
    re.I,
)
_HTTP_STATUS_RE = re.compile(r"\bHTTP/\d(?:\.\d)?\s+(\d{3})\b")
_HEADER_LINE_RE = re.compile(r"^\s*([A-Za-z0-9-]{2,64})\s*:\s*(.+?)\s*$")
_STATIC_EXTENSIONS = (
    ".css",
    ".js",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".map",
    ".webp",
    ".mp4",
    ".mp3",
)
_BAD_PATH_PREFIXES = (
    "//",
    "/static/",
    "/assets/",
    "/favicon",
    "/robots.txt",
)

_TECH_MARKERS: tuple[tuple[str, str, str], ...] = (
    ("server", "nginx", "nginx"),
    ("server", "apache", "apache"),
    ("server", "iis", "iis"),
    ("server", "gunicorn", "gunicorn"),
    ("server", "uvicorn", "uvicorn"),
    ("server", "werkzeug", "werkzeug"),
    ("x-powered-by", "php", "php"),
    ("x-powered-by", "asp.net", "aspnet"),
    ("x-powered-by", "express", "nodejs"),
    ("x-powered-by", "next.js", "nextjs"),
    ("body", "wp-content", "wordpress"),
    ("body", "wp-includes", "wordpress"),
    ("body", "csrfmiddlewaretoken", "django"),
    ("body", "__next_data__", "nextjs"),
    ("body", "ng-version", "angular"),
    ("body", "data-reactroot", "react"),
    ("body", "vue.js", "vue"),
    ("body", "whitelabel error page", "spring"),
    ("body", "x-application-context", "spring"),
    ("body", "actuator", "spring"),
    ("body", "laravel_session", "laravel"),
    ("body", "thinkphp", "thinkphp"),
    ("body", "jinja2", "jinja2"),
    ("body", "twig", "twig"),
    ("body", "flask", "flask"),
    ("body", "django", "django"),
    ("body", "rails", "rails"),
    ("body", "express", "nodejs"),
    ("body", "fastapi", "fastapi"),
    ("body", "swagger", "swagger"),
    ("body", "graphql", "graphql"),
    ("body", "jquery", "jquery"),
    ("body", "bootstrap", "bootstrap"),
    ("body", "element-ui", "elementui"),
    ("body", "ant-design", "antdesign"),
)

_COOKIE_TECHS: tuple[tuple[str, str], ...] = (
    ("phpsessid", "php"),
    ("jsessionid", "java"),
    ("laravel_session", "laravel"),
    ("csrftoken", "django"),
    ("connect.sid", "nodejs"),
    ("asp.net_sessionid", "aspnet"),
    ("sessionid", "python"),
    ("grafana_session", "grafana"),
)

_ERROR_MARKERS: tuple[tuple[str, str], ...] = (
    ("sql", "sql syntax"),
    ("sql", "you have an error in your sql"),
    ("sql", "mysql_fetch"),
    ("sql", "mysqli"),
    ("sql", "pg_query"),
    ("sql", "postgresql"),
    ("sql", "sqlite3.operationalerror"),
    ("sql", "ora-0"),
    ("sql", "unclosed quotation mark"),
    ("template", "templatesyntaxerror"),
    ("template", "jinja2.exceptions"),
    ("template", "twig\\error"),
    ("template", "freemarker"),
    ("template", "velocity"),
    ("template", "org.thymeleaf"),
    ("stack", "traceback (most recent call last)"),
    ("stack", "stack trace"),
    ("stack", "at java."),
    ("stack", "goroutine"),
    ("stack", "panic:"),
    ("debug", "debug=true"),
    ("debug", "whoops"),
    ("debug", "werkzeug debugger"),
    ("xxe", "xml parsing error"),
    ("deserialization", "java.io.objectinputstream"),
    ("deserialization", "pickle.loads"),
    ("ldap", "ldap_search"),
    ("path", "no such file or directory"),
    ("path", "permission denied"),
)

_AUTH_MARKERS = (
    "login",
    "signin",
    "sign-in",
    "password",
    "username",
    "session",
    "authorization",
    "bearer",
    "jwt",
    "csrf",
)


def _clip(text: Any, limit: int) -> str:
    value = " ".join(str(text or "").replace("\x00", " ").split())
    return value if len(value) <= limit else value[: max(0, limit - 1)] + "…"


def _dedupe(values: Iterable[str], limit: int) -> list[str]:
    out: list[str] = []
    for raw in values:
        value = str(raw or "").strip()
        if value and value not in out:
            out.append(value)
        if len(out) >= limit:
            break
    return out


def _looks_like_path(value: str) -> bool:
    text = str(value or "").strip()
    if not text.startswith("/") or text.startswith("//"):
        return False
    lower = text.lower()
    if lower.startswith(_BAD_PATH_PREFIXES):
        return False
    if any(lower.split("?", 1)[0].endswith(ext) for ext in _STATIC_EXTENSIONS):
        return False
    return True


def _params_from_urls(urls: Iterable[str]) -> list[str]:
    names: list[str] = []
    for url in urls:
        try:
            query = urlsplit(url).query
        except ValueError:
            continue
        for name, _value in parse_qsl(query, keep_blank_values=True):
            if name and name not in names:
                names.append(name[:80])
    return names[:MAX_PARAMS]


class _SurfaceHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.inline_scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.meta_generator = ""
        self.title = ""
        self._current_form: dict[str, Any] | None = None
        self._in_title = False
        self._in_script = False
        self._script_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = {str(k).lower(): (v or "") for k, v in attrs}
        if tag in {"a", "link", "script", "img", "iframe", "source"}:
            for key in ("href", "src"):
                value = data.get(key)
                if value:
                    self.links.append(value)
        if tag == "script":
            src = data.get("src")
            if src:
                self.scripts.append(src)
            self._in_script = True
            self._script_parts = []
        if tag == "form":
            self._current_form = {
                "action": data.get("action") or "",
                "method": (data.get("method") or "GET").upper(),
                "fields": [],
            }
        if tag == "input" and self._current_form is not None:
            name = data.get("name")
            if name and name not in self._current_form["fields"]:
                self._current_form["fields"].append(name[:80])
        if tag == "meta" and data.get("name", "").lower() == "generator":
            self.meta_generator = data.get("content", "")[:120]
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._in_script:
            text = "".join(self._script_parts).strip()
            if text:
                self.inline_scripts.append(text[:20000])
            self._in_script = False
            self._script_parts = []
        if tag == "form" and self._current_form is not None:
            if self._current_form.get("action") or self._current_form.get("fields"):
                self.forms.append(self._current_form)
            self._current_form = None
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_parts.append(data)
        if self._in_title:
            self.title += data


def _json_strings(value: Any, *, depth: int = 0) -> Iterable[str]:
    if depth > 8:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _json_strings(item, depth=depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _json_strings(item, depth=depth + 1)


def _extract_js(text: str) -> list[str]:
    found: list[str] = []
    for match in _JS_CALL_RE.finditer(text or ""):
        found.append(match.group(1))
    for match in _JS_CONFIG_RE.finditer(text or ""):
        found.append(match.group(1))
    for match in _JS_URL_RE.finditer(text or ""):
        found.append(match.group(1))
    return [item for item in _dedupe(found, MAX_JS) if _looks_like_path(item) or item.startswith("http")]


def _detect_tech(text: str, headers: dict[str, str], title: str, generator: str) -> dict[str, str]:
    lower_text = (text or "").lower()
    lower_headers = {
        str(k).lower(): str(v).lower() for k, v in (headers or {}).items()
    }
    found: dict[str, str] = {}

    def add(kind: str, value: str) -> None:
        key = f"{kind}:{value}"
        if key not in found:
            found[key] = value

    for header_name, marker, label in _TECH_MARKERS:
        if header_name == "body":
            if marker in lower_text:
                add("framework", label)
        else:
            header_value = lower_headers.get(header_name, "")
            if marker in header_value:
                add("server", label)
    for marker, label in _COOKIE_TECHS:
        if marker in lower_headers.get("set-cookie", "").lower():
            add("cookie", label)
    if generator:
        add("generator", _clip(generator, 60))
    if title:
        add("title", _clip(title, 60))
    return found


def _detect_errors(text: str) -> list[dict[str, str]]:
    lower = (text or "").lower()
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for kind, marker in _ERROR_MARKERS:
        if marker and marker in lower and (kind, marker) not in seen:
            seen.add((kind, marker))
            found.append({"kind": kind, "marker": marker})
    return found


def _detect_auth_signals(text: str, status: int | None, headers: dict[str, str]) -> list[str]:
    lower = (text or "").lower()
    signals: list[str] = []
    if status in {401, 403}:
        signals.append(f"status_{status}")
    if "www-authenticate" in {str(k).lower() for k in headers}:
        signals.append("www_authenticate")
    if "set-cookie" in {str(k).lower() for k in headers}:
        signals.append("set_cookie")
    for marker in _AUTH_MARKERS:
        if marker in lower:
            signals.append(marker)
            if len(signals) >= 8:
                break
    return _dedupe(signals, 8)


@dataclass
class ChallengeProfile:
    kind: str = "misc"
    whitebox: bool = False
    confidence: float = 0.0
    signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "whitebox": self.whitebox,
            "confidence": round(self.confidence, 2),
            "signals": self.signals[:12],
        }


_KIND_KEYWORDS: dict[str, tuple[str, ...]] = {
    "android": (
        "android",
        "apk",
        "mobile",
        "frida",
        "jadx",
        "smali",
        "安卓",
    ),
    "pwn": (
        "pwn",
        "binary",
        "overflow",
        "buffer",
        "heap",
        "stack",
        "libc",
        "shellcode",
        "rop",
        "use-after-free",
        "uaf",
        "格式化字符串",
    ),
    "rev": (
        "reverse",
        "逆向",
        "反编译",
        "decompile",
        "elf",
        "mach-o",
        "exe",
        "license",
        "keygen",
        "crackme",
    ),
    "crypto": (
        "crypto",
        "cipher",
        "rsa",
        "aes",
        "encrypt",
        "decrypt",
        "密码",
        "加密",
        "解密",
        "nonce",
        "signature",
    ),
    "web": (
        "web",
        "http",
        "https",
        "url",
        "login",
        "sql",
        "xss",
        "ssrf",
        "csrf",
        "jwt",
        "cookie",
        "api",
        "后台",
        "商城",
        "平台",
        "网站",
        "门户",
        "越权",
        "注入",
        "上传",
    ),
    "misc": (
        "forensics",
        "取证",
        "流量",
        "pcap",
        "stego",
        "隐写",
        "qr",
        "image",
        "图片",
        "日志",
    ),
}


def classify_challenge(
    goal: str,
    *,
    mode: str = "",
    target: str | None = None,
    handout_map: dict[str, Any] | None = None,
    handout_has_attachments: bool = False,
) -> ChallengeProfile:
    """Classify a challenge from generic text/attachment/entry-point signals."""
    text = f"{goal or ''}\n{json.dumps(handout_map or {}, ensure_ascii=False)}".lower()
    scores: dict[str, int] = {}
    signals: list[str] = []
    for kind, words in _KIND_KEYWORDS.items():
        score = 0
        for word in words:
            if word and word in text:
                score += 1
                if len(signals) < 10:
                    signals.append(f"{kind}:{word}")
        scores[kind] = score

    scheme = ""
    if target:
        try:
            scheme = urlsplit(target).scheme.lower()
        except ValueError:
            scheme = ""
    if scheme in {"http", "https"}:
        scores["web"] = scores.get("web", 0) + 3
        signals.append("entry:http")
    elif scheme in {"ssh", "tcp", "ldap", "mysql", "postgres", "redis"}:
        scores["pwn"] = scores.get("pwn", 0) + 2
        signals.append("entry:tcp")

    map_text = json.dumps(handout_map or {}, ensure_ascii=False).lower()
    if ".apk" in map_text or "androidmanifest" in map_text:
        scores["android"] = scores.get("android", 0) + 4
        signals.append("handout:apk")
    if "elf" in map_text or map_text.count(".so") >= 1:
        scores["pwn"] = scores.get("pwn", 0) + 2
        signals.append("handout:elf")
    if ".pcap" in map_text:
        scores["misc"] = scores.get("misc", 0) + 3
        signals.append("handout:pcap")
    if any(ext in map_text for ext in (".py", ".go", ".java", ".php", ".js", ".rb")):
        scores["web"] = scores.get("web", 0) + 1
        signals.append("handout:source")

    if "offline" in (mode or "").lower():
        scores["rev"] = scores.get("rev", 0) + 1
    if handout_has_attachments:
        signals.append("handout:attached")

    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    best, best_score = ranked[0] if ranked else ("misc", 0)
    second = ranked[1][1] if len(ranked) > 1 else 0
    if best_score <= 0:
        best = "misc"
        best_score = 0
    confidence = 0.0
    if best_score > 0:
        confidence = min(0.95, 0.35 + 0.12 * best_score + 0.1 * max(0, best_score - second))
    whitebox = bool(handout_has_attachments or "handout" in (mode or "").lower() or "offline" in (mode or "").lower())
    return ChallengeProfile(
        kind=best,
        whitebox=whitebox,
        confidence=confidence,
        signals=_dedupe(signals, 12),
    )


def extract_surface(
    text: str,
    *,
    base_url: str = "",
    headers: dict[str, str] | None = None,
    status: int | None = None,
    content_type: str = "",
) -> dict[str, Any]:
    """Extract a bounded, deterministic surface view from one observation."""
    body = str(text or "")
    headers = {str(k): str(v) for k, v in (headers or {}).items()}
    parser = _SurfaceHTMLParser()
    try:
        parser.feed(body)
    except Exception:
        # Malformed HTML must never abort an observation.
        pass

    urls: list[str] = []
    paths: list[str] = []
    hosts: list[str] = []
    js_candidates: list[str] = []

    for match in _URL_RE.finditer(body):
        urls.append(match.group(0).rstrip(".,;)"))
    for match in _HOST_PORT_RE.finditer(body):
        host = match.group(1)
        port = match.group(2)
        hosts.append(f"{host}:{port}" if port else host)
    for match in _PATH_RE.finditer(body):
        candidate = match.group(1).rstrip(".,;:)]}'\"")
        if _looks_like_path(candidate):
            paths.append(candidate)

    for link in parser.links:
        absolute = urljoin(base_url, link) if base_url else link
        if absolute.startswith("http"):
            urls.append(absolute)
        elif _looks_like_path(absolute):
            paths.append(absolute)
    for script in parser.inline_scripts:
        js_candidates.extend(_extract_js(script))
    for script in parser.scripts:
        absolute = urljoin(base_url, script) if base_url else script
        if absolute.startswith("http"):
            urls.append(absolute)
        elif _looks_like_path(absolute):
            paths.append(absolute)

    forms: list[dict[str, Any]] = []
    for form in parser.forms[:MAX_FORMS]:
        action = str(form.get("action") or "")
        absolute = urljoin(base_url, action) if base_url and action else action
        forms.append(
            {
                "action": absolute[:240],
                "method": str(form.get("method") or "GET").upper()[:12],
                "fields": [str(f)[:80] for f in (form.get("fields") or [])][:MAX_PARAMS],
            }
        )

    # JSON bodies: walk string values, but only keep URL/path-looking ones.
    stripped = body.lstrip()
    if content_type.lower().startswith("application/json") or stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(body)
        except (ValueError, TypeError):
            parsed = None
        if parsed is not None:
            for value in _json_strings(parsed):
                if value.startswith("http"):
                    urls.append(value)
                elif _looks_like_path(value):
                    paths.append(value)

    tech = _detect_tech(body, headers, parser.title, parser.meta_generator)
    errors = _detect_errors(body)
    auth = _detect_auth_signals(body, status, headers)
    params = _params_from_urls(urls + paths)
    for form in forms:
        for name in form.get("fields") or []:
            if name not in params and len(params) < MAX_PARAMS:
                params.append(name)

    return {
        "urls": _dedupe(urls, MAX_URLS),
        "paths": _dedupe([p for p in paths if _looks_like_path(p)], MAX_PATHS),
        "hosts": _dedupe(hosts, MAX_HOSTS),
        "forms": forms,
        "js_endpoints": _dedupe(js_candidates, MAX_JS),
        "params": params,
        "technologies": tech,
        "errors": errors[:10],
        "auth_signals": auth,
        "title": _clip(parser.title, 120),
        "content_type": _clip(content_type, 80),
        "status": status,
    }


def extract_http_status_lines(text: str) -> list[int]:
    """Return HTTP status codes found in raw text (e.g. script output)."""
    return [int(m.group(1)) for m in _HTTP_STATUS_RE.finditer(text or "")][-20:]


def extract_headers_from_text(text: str) -> dict[str, str]:
    """Best-effort header extraction from script/curl output."""
    headers: dict[str, str] = {}
    for line in (text or "").splitlines()[:200]:
        match = _HEADER_LINE_RE.match(line)
        if match:
            name = match.group(1)
            if name.lower() in {
                "server",
                "x-powered-by",
                "set-cookie",
                "content-type",
                "location",
                "www-authenticate",
            }:
                headers[name] = match.group(2)[:240]
    return headers


def extract_workbench_surface(text: str, *, base_url: str = "") -> dict[str, Any]:
    """Extract surface hints from bounded script output."""
    result = extract_surface(
        text,
        base_url=base_url,
        headers=extract_headers_from_text(text),
        status=(extract_http_status_lines(text) or [None])[-1],
    )
    return result
