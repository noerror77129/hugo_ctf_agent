"""Deterministic, zero-dependency HTTP/1.x wire telemetry parser.

Parses raw ``(up_bytes, down_bytes)`` pairs captured by ``NetBroker`` as well
as structured HTTP tool exchanges into normalized ``WireTransaction`` records.
Never stores raw secrets, passwords, cookies, or flag strings inside metadata;
only structural keys, normalized routes, status codes, hashes, and safe hints.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import zlib
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Iterable
from urllib.parse import parse_qsl, urljoin, urlsplit

try:
    import brotli  # type: ignore
except Exception:  # pragma: no cover - optional runtime dep
    brotli = None

MAX_TX_PER_CONN = 16
MAX_PARSE_BODY_BYTES = 512 * 1024
MAX_LIST_ITEMS = 40

_HTTP_REQ_LINE_RE = re.compile(
    rb"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+(\S+)\s+HTTP/(\d\.\d)\r?\n"
)
_HTTP_RESP_LINE_RE = re.compile(rb"^HTTP/(\d(?:\.\d)?)\s+(\d{3})(?:[^\r\n]*)\r?\n")

_UUID_SEG_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_INT_SEG_RE = re.compile(r"^\d{1,20}$")
_HEX_SEG_RE = re.compile(r"^[0-9a-fA-F]{16,128}$")

_JS_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|XMLHttpRequest\.open|\.open)\s*\(\s*['"`]([^'"`\s]{1,220})""",
    re.I,
)
_JS_ROUTE_RE = re.compile(
    r"""(?:url|endpoint|api|action|route|path|baseURL|base_url)\s*[:=]\s*['"`](/[^'"`\s]{1,200})['"`]""",
    re.I,
)
_JS_API_LITERAL_RE = re.compile(
    r"""['"`](/(?:api|v\d+|admin|auth|user|users|account|login|logout|register|upload|download|export|import|graphql|internal|debug|metrics|actuator|files|proxy|webhook|token|oauth)[A-Za-z0-9_./:-]{0,160})['"`]""",
    re.I,
)
_INTERNAL_HOST_RE = re.compile(
    r"\b((?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3})(?::(\d{1,5}))?\b"
)

_STATIC_EXTS = (
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".webp",
    ".mp4",
    ".mp3",
    ".pdf",
)

_TECH_HEADER_MARKERS: tuple[tuple[str, str, str], ...] = (
    ("server", "nginx", "nginx"),
    ("server", "apache", "apache"),
    ("server", "werkzeug", "flask"),
    ("server", "gunicorn", "python"),
    ("server", "uvicorn", "fastapi"),
    ("server", "caddy", "caddy"),
    ("server", "openresty", "openresty"),
    ("server", "jetty", "java"),
    ("server", "tomcat", "java"),
    ("server", "iis", "aspnet"),
    ("x-powered-by", "php", "php"),
    ("x-powered-by", "express", "express"),
    ("x-powered-by", "next.js", "nextjs"),
    ("x-powered-by", "asp.net", "aspnet"),
    ("x-powered-by", "flask", "flask"),
)

_TECH_BODY_MARKERS: tuple[tuple[str, str], ...] = (
    ("csrfmiddlewaretoken", "django"),
    ("__next_data__", "nextjs"),
    ("whitelabel error page", "spring"),
    ("x-application-context", "spring"),
    ("laravel_session", "laravel"),
    ("wp-content", "wordpress"),
    ("ng-version", "angular"),
    ("data-reactroot", "react"),
    ("__nuxt__", "nuxt"),
    ("graphql", "graphql"),
    ("swagger-ui", "swagger"),
    ("openapi", "openapi"),
    ("werkzeug debugger", "werkzeug_debug"),
)

_ERROR_INDICATORS: tuple[tuple[str, str], ...] = (
    ("sql_error", "sql syntax"),
    ("sql_error", "sqlite3.operationalerror"),
    ("sql_error", "syntax error at or near"),
    ("sql_error", "you have an error in your sql"),
    ("sql_error", "pg_query"),
    ("sql_error", "ora-0"),
    ("template_error", "jinja2.exceptions"),
    ("template_error", "templatesyntaxerror"),
    ("template_error", "freemarker.core"),
    ("template_error", "twig\\error"),
    ("traceback", "traceback (most recent call last)"),
    ("traceback", "java.lang."),
    ("traceback", "fatal error: uncaught"),
    ("traceback", "referenceerror:"),
    ("traceback", "typeerror:"),
    ("serialization_error", "unpickle"),
    ("serialization_error", "objectinputstream"),
    ("serialization_error", "unserialize()"),
    ("path_error", "no such file or directory"),
    ("path_error", "permission denied"),
    ("path_error", "failed to open stream"),
)


@dataclass
class WireTransaction:
    host: str = ""
    port: int = 0
    method: str = "GET"
    raw_path: str = "/"
    normalized_path: str = "/"
    query_keys: list[str] = field(default_factory=list)
    body_keys: list[str] = field(default_factory=list)
    request_content_type: str = ""
    has_auth: bool = False
    cookie_names: list[str] = field(default_factory=list)
    jwt_meta: dict[str, Any] = field(default_factory=dict)
    test_categories: list[str] = field(default_factory=list)
    status_code: int | None = None
    response_content_type: str = ""
    body_length: int = 0
    body_sha256: str = ""
    set_cookie_names: list[str] = field(default_factory=list)
    location_path: str = ""
    technologies: dict[str, str] = field(default_factory=dict)
    discovered_paths: list[str] = field(default_factory=list)
    discovered_forms: list[dict[str, Any]] = field(default_factory=list)
    discovered_js_endpoints: list[str] = field(default_factory=list)
    discovered_hosts: list[str] = field(default_factory=list)
    error_indicators: list[str] = field(default_factory=list)
    title: str = ""
    up_artifact_id: str | None = None
    down_artifact_id: str | None = None
    source: str = "wire"

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "method": self.method,
            "raw_path": self.raw_path,
            "normalized_path": self.normalized_path,
            "query_keys": list(self.query_keys),
            "body_keys": list(self.body_keys),
            "request_content_type": self.request_content_type,
            "has_auth": self.has_auth,
            "cookie_names": list(self.cookie_names),
            "jwt_meta": dict(self.jwt_meta),
            "test_categories": list(self.test_categories),
            "status_code": self.status_code,
            "response_content_type": self.response_content_type,
            "body_length": self.body_length,
            "body_sha256": self.body_sha256,
            "set_cookie_names": list(self.set_cookie_names),
            "location_path": self.location_path,
            "technologies": dict(self.technologies),
            "discovered_paths": list(self.discovered_paths),
            "discovered_forms": list(self.discovered_forms),
            "discovered_js_endpoints": list(self.discovered_js_endpoints),
            "discovered_hosts": list(self.discovered_hosts),
            "error_indicators": list(self.error_indicators),
            "title": self.title,
            "up_artifact_id": self.up_artifact_id,
            "down_artifact_id": self.down_artifact_id,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WireTransaction":
        return cls(
            host=str(data.get("host") or ""),
            port=int(data.get("port") or 0),
            method=str(data.get("method") or "GET").upper(),
            raw_path=str(data.get("raw_path") or "/"),
            normalized_path=str(data.get("normalized_path") or "/"),
            query_keys=[str(x) for x in (data.get("query_keys") or [])][:MAX_LIST_ITEMS],
            body_keys=[str(x) for x in (data.get("body_keys") or [])][:MAX_LIST_ITEMS],
            request_content_type=str(data.get("request_content_type") or ""),
            has_auth=bool(data.get("has_auth", False)),
            cookie_names=[str(x) for x in (data.get("cookie_names") or [])][:20],
            jwt_meta=dict(data.get("jwt_meta") or {}),
            test_categories=[str(x) for x in (data.get("test_categories") or [])][:10],
            status_code=(
                int(data["status_code"])
                if data.get("status_code") is not None
                else None
            ),
            response_content_type=str(data.get("response_content_type") or ""),
            body_length=int(data.get("body_length") or 0),
            body_sha256=str(data.get("body_sha256") or ""),
            set_cookie_names=[str(x) for x in (data.get("set_cookie_names") or [])][:20],
            location_path=str(data.get("location_path") or ""),
            technologies={
                str(k): str(v) for k, v in dict(data.get("technologies") or {}).items()
            },
            discovered_paths=[str(x) for x in (data.get("discovered_paths") or [])][:MAX_LIST_ITEMS],
            discovered_forms=[
                dict(x) for x in (data.get("discovered_forms") or []) if isinstance(x, dict)
            ][:20],
            discovered_js_endpoints=[
                str(x) for x in (data.get("discovered_js_endpoints") or [])
            ][:MAX_LIST_ITEMS],
            discovered_hosts=[str(x) for x in (data.get("discovered_hosts") or [])][:20],
            error_indicators=[str(x) for x in (data.get("error_indicators") or [])][:16],
            title=str(data.get("title") or "")[:140],
            up_artifact_id=data.get("up_artifact_id"),
            down_artifact_id=data.get("down_artifact_id"),
            source=str(data.get("source") or "wire"),
        )


def normalize_http_path(raw_path: str) -> str:
    """Normalize dynamic path segments so endpoint graphs stay compact."""
    text = str(raw_path or "").strip()
    if not text:
        return "/"
    if "://" in text:
        parsed = urlsplit(text)
        text = parsed.path or "/"
    else:
        text = text.split("?", 1)[0].split("#", 1)[0]
    if not text.startswith("/"):
        text = "/" + text
    parts = text.split("/")
    out: list[str] = []
    for seg in parts:
        if not seg:
            continue
        if _UUID_SEG_RE.match(seg):
            out.append("{uuid}")
        elif _INT_SEG_RE.match(seg):
            out.append("{id}")
        elif _HEX_SEG_RE.match(seg):
            out.append("{hex}")
        else:
            out.append(seg[:80])
    return "/" + "/".join(out)


def _is_interesting_path(path: str) -> bool:
    low = path.lower().split("?", 1)[0]
    if not low.startswith("/") or low.startswith("//"):
        return False
    if any(low.endswith(ext) for ext in _STATIC_EXTS):
        return False
    return len(path) <= 220


def _decode_jwt_meta(token: str) -> dict[str, Any]:
    """Decode only structural metadata of a JWT (alg, kid, claim keys/role hints)."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {}
    meta: dict[str, Any] = {}
    for idx, label in ((0, "header"), (1, "payload")):
        seg = parts[idx]
        pad = "=" * ((4 - len(seg) % 4) % 4)
        try:
            raw = base64.urlsafe_b64decode(seg + pad)
            obj = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            return {}
        if not isinstance(obj, dict):
            return {}
        if label == "header":
            if "alg" in obj:
                meta["alg"] = str(obj["alg"])[:32]
            if "kid" in obj:
                meta["has_kid"] = True
            if "jku" in obj or "x5u" in obj or "jwk" in obj:
                meta["has_key_header"] = True
        else:
            meta["claim_keys"] = sorted(str(k)[:40] for k in obj.keys())[:16]
            for role_key in ("role", "roles", "is_admin", "admin", "scope", "sub"):
                if role_key in obj:
                    val = obj[role_key]
                    if isinstance(val, (bool, int)):
                        meta[role_key] = val
                    elif isinstance(val, str) and len(val) <= 32:
                        meta[role_key] = val
    return meta


def _parse_headers(header_blob: bytes) -> tuple[dict[str, str], list[tuple[str, str]]]:
    headers: dict[str, str] = {}
    multi: list[tuple[str, str]] = []
    for raw_line in header_blob.split(b"\n"):
        line = raw_line.rstrip(b"\r")
        if b":" not in line:
            continue
        k, v = line.split(b":", 1)
        key = k.decode("latin-1", errors="replace").strip().lower()
        val = v.decode("latin-1", errors="replace").strip()
        if not key:
            continue
        multi.append((key, val))
        if key not in headers:
            headers[key] = val
    return headers, multi


def _decode_chunked(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    total = len(raw)
    while pos < total and len(out) < MAX_PARSE_BODY_BYTES:
        nl = raw.find(b"\n", pos)
        if nl == -1:
            break
        size_line = raw[pos:nl].strip().split(b";", 1)[0]
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            return raw[:MAX_PARSE_BODY_BYTES]
        pos = nl + 1
        if chunk_size <= 0:
            break
        chunk = raw[pos : pos + chunk_size]
        out.extend(chunk)
        pos += chunk_size
        if pos < total and raw[pos : pos + 1] == b"\r":
            pos += 1
        if pos < total and raw[pos : pos + 1] == b"\n":
            pos += 1
    return bytes(out[:MAX_PARSE_BODY_BYTES])


def _decompress_body(raw: bytes, content_encoding: str) -> bytes:
    enc = content_encoding.lower().strip()
    if not raw or not enc or enc == "identity":
        return raw[:MAX_PARSE_BODY_BYTES]
    try:
        if "gzip" in enc:
            return gzip.decompress(raw)[:MAX_PARSE_BODY_BYTES]
        if "deflate" in enc:
            try:
                return zlib.decompress(raw)[:MAX_PARSE_BODY_BYTES]
            except zlib.error:
                return zlib.decompress(raw, -zlib.MAX_WBITS)[:MAX_PARSE_BODY_BYTES]
        if "br" in enc and brotli is not None:
            return brotli.decompress(raw)[:MAX_PARSE_BODY_BYTES]
    except Exception:
        return raw[:MAX_PARSE_BODY_BYTES]
    return raw[:MAX_PARSE_BODY_BYTES]


def _split_http_messages(stream: bytes, *, is_request: bool) -> list[tuple[bytes, bytes, bytes]]:
    """Split a raw HTTP/1.x byte stream into (start_line, headers_blob, body_bytes)."""
    out: list[tuple[bytes, bytes, bytes]] = []
    pos = 0
    total = len(stream)
    line_re = _HTTP_REQ_LINE_RE if is_request else _HTTP_RESP_LINE_RE
    while pos < total and len(out) < MAX_TX_PER_CONN:
        # Skip leading CRLF noise between pipelined messages
        while pos < total and stream[pos : pos + 1] in {b"\r", b"\n"}:
            pos += 1
        if pos >= total:
            break
        m = line_re.match(stream[pos : pos + 4096])
        if not m:
            break
        sep_idx = stream.find(b"\r\n\r\n", pos)
        sep_len = 4
        if sep_idx == -1:
            sep_idx = stream.find(b"\n\n", pos)
            sep_len = 2
        if sep_idx == -1:
            break
        head_section = stream[pos:sep_idx]
        nl = head_section.find(b"\n")
        start_line = head_section[:nl].rstrip(b"\r") if nl != -1 else head_section
        headers_blob = head_section[nl + 1 :] if nl != -1 else b""
        headers, _ = _parse_headers(headers_blob)
        body_start = sep_idx + sep_len

        te = headers.get("transfer-encoding", "").lower()
        cl_raw = headers.get("content-length", "").strip()
        if "chunked" in te:
            # Find end of chunked stream (0\r\n\r\n)
            end_marker = stream.find(b"\r\n0\r\n\r\n", body_start)
            if end_marker != -1:
                body_raw = stream[body_start : end_marker + 7]
                next_pos = end_marker + 7
            else:
                body_raw = stream[body_start:]
                next_pos = total
            body_decoded = _decode_chunked(body_raw)
        elif cl_raw.isdigit():
            cl = int(cl_raw)
            body_decoded = stream[body_start : body_start + cl]
            next_pos = min(total, body_start + cl)
        else:
            # For requests with no Content-Length, body is empty; for responses, consume to EOF
            # or next HTTP/ response boundary.
            if is_request:
                body_decoded = b""
                next_pos = body_start
            else:
                next_http = stream.find(b"\r\nHTTP/", body_start)
                if next_http != -1:
                    body_decoded = stream[body_start:next_http]
                    next_pos = next_http + 2
                else:
                    body_decoded = stream[body_start:]
                    next_pos = total

        body_decoded = _decompress_body(body_decoded, headers.get("content-encoding", ""))
        out.append((start_line, headers_blob, body_decoded))
        if next_pos <= pos:
            break
        pos = next_pos
    return out


class _HtmlSurfaceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.paths: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.scripts: list[str] = []
        self.title: str = ""
        self._in_title = False
        self._cur_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if t == "title":
            self._in_title = True
        elif t in {"a", "link", "area", "iframe"}:
            href = amap.get("href") or amap.get("src") or ""
            if href:
                self.paths.append(href)
        elif t == "script":
            src = amap.get("src") or ""
            if src:
                self.scripts.append(src)
        elif t == "form":
            self._cur_form = {
                "action": amap.get("action") or "",
                "method": (amap.get("method") or "GET").upper(),
                "fields": [],
            }
            self.forms.append(self._cur_form)
        elif t in {"input", "select", "textarea", "button"} and self._cur_form is not None:
            name = amap.get("name") or amap.get("id") or ""
            if name and name not in self._cur_form["fields"] and len(self._cur_form["fields"]) < 24:
                self._cur_form["fields"].append(name[:64])

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "form":
            self._cur_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title and len(self.title) < 120:
            self.title += data.strip()


def _extract_body_keys(body: bytes, content_type: str) -> list[str]:
    if not body:
        return []
    ct = content_type.lower()
    text = body[:65536].decode("utf-8", errors="replace")
    keys: list[str] = []
    if "json" in ct or text.lstrip().startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                keys = [str(k)[:64] for k in obj.keys()][:MAX_LIST_ITEMS]
        except Exception:
            pass
    if not keys and ("form-urlencoded" in ct or ("=" in text and "&" in text and "<" not in text[:80])):
        try:
            pairs = parse_qsl(text, keep_blank_values=True)
            seen: list[str] = []
            for k, _ in pairs:
                kk = str(k).strip()[:64]
                if kk and kk not in seen:
                    seen.append(kk)
            keys = seen[:MAX_LIST_ITEMS]
        except Exception:
            pass
    if not keys and "multipart/form-data" in ct:
        for m in re.finditer(r'name="([^"]{1,64})"', text):
            name = m.group(1)
            if name not in keys:
                keys.append(name)
                if len(keys) >= MAX_LIST_ITEMS:
                    break
    return keys


def _classify_request_categories(
    *,
    method: str,
    raw_path: str,
    query_keys: list[str],
    body_keys: list[str],
    req_headers: dict[str, str],
    req_body: bytes,
) -> list[str]:
    """Deterministically classify what test categories a wire request exercised."""
    cats: list[str] = []
    m = method.upper()
    body_sample = req_body[:8192].decode("utf-8", errors="replace")
    combined = f"{raw_path} {body_sample}"
    low = combined.lower()

    if m in {"PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"}:
        cats.append("method_variation")
    if "authorization" in req_headers or "cookie" in req_headers:
        cats.append("authenticated_check")
    if any(h in req_headers for h in ("x-forwarded-for", "x-original-url", "x-rewrite-url", "x-forwarded-host")):
        cats.append("header_routing_check")
    if "multipart/form-data" in req_headers.get("content-type", "").lower():
        cats.append("file_upload_check")
    if "/graphql" in raw_path.lower() or "__schema" in low or "introspectionquery" in low:
        cats.append("graphql_check")
    if "../" in combined or "..%2f" in low or "%2e%2e" in low or "..;/" in combined:
        cats.append("path_traversal_check")
    if any(tok in combined for tok in ("{{", "${", "<%", "#{", "{%")):
        cats.append("template_syntax_check")
    if any(tok in low for tok in ("union select", "order by", "' or ", "\" or ", "sleep(", "pg_sleep", "waitfor delay")):
        cats.append("query_syntax_check")
    if any(tok in low for tok in ("http://127.", "http://localhost", "http://169.254.", "file://", "gopher://", "dict://")):
        cats.append("url_redirect_ssrf_check")
    if any(tok in low for tok in ("<script", "onerror=", "onload=", "javascript:")):
        cats.append("dom_script_check")
    if query_keys or body_keys:
        cats.append("param_interaction")
    if not cats:
        cats.append("surface_probe")
    return cats[:6]


def parse_http_response_surface(
    *,
    headers: dict[str, str],
    multi_headers: list[tuple[str, str]],
    body: bytes,
    base_url: str = "",
) -> dict[str, Any]:
    """Extract structured, non-sensitive surface intelligence from a complete HTTP response."""
    ct = headers.get("content-type", "").lower()
    text = body[:MAX_PARSE_BODY_BYTES].decode("utf-8", errors="replace")
    low = text.lower()

    tech: dict[str, str] = {}
    for hdr, needle, label in _TECH_HEADER_MARKERS:
        if needle in headers.get(hdr, "").lower():
            tech[label] = headers.get(hdr, "")[:60]
    for needle, label in _TECH_BODY_MARKERS:
        if needle in low:
            tech.setdefault(label, label)

    set_cookies: list[str] = []
    for k, v in multi_headers:
        if k == "set-cookie":
            cname = v.split("=", 1)[0].strip()[:64]
            if cname and cname not in set_cookies:
                set_cookies.append(cname)
                cl = cname.lower()
                if "phpsessid" in cl:
                    tech.setdefault("php", "cookie")
                elif "jsessionid" in cl:
                    tech.setdefault("java", "cookie")
                elif "csrftoken" in cl:
                    tech.setdefault("django", "cookie")
                elif "connect.sid" in cl:
                    tech.setdefault("express", "cookie")

    errors: list[str] = []
    for kind, needle in _ERROR_INDICATORS:
        if needle in low and kind not in errors:
            errors.append(kind)

    paths: list[str] = []
    forms: list[dict[str, Any]] = []
    js_endpoints: list[str] = []
    title = ""

    def _add_path(raw: str) -> None:
        raw_s = str(raw or "").strip()
        if not raw_s or raw_s.startswith(("#", "mailto:", "javascript:", "data:")):
            return
        if raw_s.startswith("http://") or raw_s.startswith("https://"):
            sp = urlsplit(raw_s)
            if base_url:
                bp = urlsplit(base_url)
                if sp.hostname and bp.hostname and sp.hostname != bp.hostname:
                    return
            candidate = sp.path or "/"
        else:
            candidate = urljoin(base_url or "http://target/", raw_s)
            candidate = urlsplit(candidate).path or "/"
        if _is_interesting_path(candidate) and candidate not in paths and len(paths) < MAX_LIST_ITEMS:
            paths.append(candidate)

    if "html" in ct or "<html" in low[:512] or "<form" in low[:4096]:
        parser = _HtmlSurfaceParser()
        try:
            parser.feed(text[:262144])
        except Exception:
            pass
        title = parser.title.strip()[:140]
        for p in parser.paths:
            _add_path(p)
        for s in parser.scripts:
            if s and len(js_endpoints) < MAX_LIST_ITEMS:
                sp = urlsplit(urljoin(base_url or "http://target/", s)).path
                if sp and sp not in js_endpoints:
                    js_endpoints.append(sp[:200])
        for f in parser.forms[:20]:
            act = f.get("action") or ""
            if act:
                act_path = urlsplit(urljoin(base_url or "http://target/", act)).path or "/"
            else:
                act_path = urlsplit(base_url).path or "/" if base_url else "/"
            forms.append(
                {
                    "method": f.get("method") or "GET",
                    "action": act_path[:200],
                    "fields": list(f.get("fields") or [])[:20],
                }
            )

    if "javascript" in ct or "ecmascript" in ct or "html" in ct or "json" in ct:
        for rx in (_JS_CALL_RE, _JS_ROUTE_RE, _JS_API_LITERAL_RE):
            for m in rx.finditer(text[:262144]):
                ep = m.group(1).strip()
                if ep.startswith("http://") or ep.startswith("https://"):
                    ep = urlsplit(ep).path or "/"
                if _is_interesting_path(ep) and ep not in js_endpoints:
                    js_endpoints.append(ep[:200])
                    if len(js_endpoints) >= MAX_LIST_ITEMS:
                        break
            if len(js_endpoints) >= MAX_LIST_ITEMS:
                break

    hosts: list[str] = []
    for m in _INTERNAL_HOST_RE.finditer(text[:131072]):
        hp = f"{m.group(1)}:{m.group(2)}" if m.group(2) else m.group(1)
        if hp not in hosts:
            hosts.append(hp)
            if len(hosts) >= 20:
                break

    loc_raw = headers.get("location", "").strip()
    location_path = ""
    if loc_raw:
        location_path = urlsplit(loc_raw).path or loc_raw[:160]
        _add_path(loc_raw)

    return {
        "technologies": tech,
        "set_cookie_names": set_cookies,
        "error_indicators": errors,
        "discovered_paths": paths,
        "discovered_forms": forms,
        "discovered_js_endpoints": js_endpoints,
        "discovered_hosts": hosts,
        "location_path": location_path[:180],
        "title": title,
    }


def _extract_request_auth(headers: dict[str, str]) -> tuple[bool, list[str], dict[str, Any]]:
    has_auth = False
    cookie_names: list[str] = []
    jwt_meta: dict[str, Any] = {}
    auth = headers.get("authorization", "").strip()
    if auth:
        has_auth = True
        if auth.lower().startswith("bearer "):
            jwt_meta = _decode_jwt_meta(auth[7:].strip())
    cookie_hdr = headers.get("cookie", "")
    if cookie_hdr:
        has_auth = True
        for piece in cookie_hdr.split(";"):
            if "=" not in piece:
                continue
            cname, cval = piece.split("=", 1)
            cname = cname.strip()[:64]
            if cname and cname not in cookie_names:
                cookie_names.append(cname)
            if not jwt_meta and cval.strip().count(".") == 2:
                decoded = _decode_jwt_meta(cval.strip())
                if decoded:
                    jwt_meta = decoded
    return has_auth, cookie_names[:20], jwt_meta


def parse_http_wire_pair(
    up_bytes: bytes,
    down_bytes: bytes,
    *,
    host: str = "",
    port: int = 0,
    up_artifact_id: str | None = None,
    down_artifact_id: str | None = None,
    source: str = "wire",
) -> list[WireTransaction]:
    """Parse raw client->server and server->client byte streams into WireTransactions."""
    reqs = _split_http_messages(up_bytes or b"", is_request=True)
    resps = _split_http_messages(down_bytes or b"", is_request=False)
    if not reqs:
        return []
    out: list[WireTransaction] = []
    for idx, (req_line, req_hdr_blob, req_body) in enumerate(reqs):
        m = _HTTP_REQ_LINE_RE.match(req_line + b"\n")
        if not m:
            continue
        method = m.group(1).decode("ascii", errors="replace").upper()
        target_raw = m.group(2).decode("latin-1", errors="replace")
        req_headers, _ = _parse_headers(req_hdr_blob)
        effective_host = host
        effective_port = port
        if target_raw.startswith("http://") or target_raw.startswith("https://"):
            sp = urlsplit(target_raw)
            effective_host = effective_host or (sp.hostname or "")
            effective_port = effective_port or (sp.port or (443 if sp.scheme == "https" else 80))
            raw_path = sp.path + (f"?{sp.query}" if sp.query else "")
        else:
            raw_path = target_raw
            if not effective_host and "host" in req_headers:
                hval = req_headers["host"]
                if ":" in hval and not hval.startswith("["):
                    hp_host, hp_port = hval.rsplit(":", 1)
                    effective_host = hp_host.strip()
                    if hp_port.isdigit():
                        effective_port = effective_port or int(hp_port)
                else:
                    effective_host = hval.strip()

        sp_path = urlsplit(raw_path)
        query_keys = list(dict.fromkeys(k[:64] for k, _ in parse_qsl(sp_path.query, keep_blank_values=True)))[:MAX_LIST_ITEMS]
        req_ct = req_headers.get("content-type", "")[:100]
        body_keys = _extract_body_keys(req_body, req_ct)
        has_auth, cookie_names, jwt_meta = _extract_request_auth(req_headers)
        categories = _classify_request_categories(
            method=method,
            raw_path=raw_path,
            query_keys=query_keys,
            body_keys=body_keys,
            req_headers=req_headers,
            req_body=req_body,
        )

        status_code: int | None = None
        resp_ct = ""
        body_len = 0
        body_sha = ""
        surface: dict[str, Any] = {}
        if idx < len(resps):
            resp_line, resp_hdr_blob, resp_body = resps[idx]
            rm = _HTTP_RESP_LINE_RE.match(resp_line + b"\n")
            if rm:
                status_code = int(rm.group(2))
            resp_headers, resp_multi = _parse_headers(resp_hdr_blob)
            resp_ct = resp_headers.get("content-type", "")[:100]
            body_len = len(resp_body)
            body_sha = hashlib.sha256(resp_body).hexdigest()[:16] if resp_body else ""
            base_url = f"http://{effective_host}:{effective_port}{sp_path.path}" if effective_host and effective_port else sp_path.path
            surface = parse_http_response_surface(
                headers=resp_headers,
                multi_headers=resp_multi,
                body=resp_body,
                base_url=base_url,
            )

        out.append(
            WireTransaction(
                host=effective_host.lower(),
                port=int(effective_port or 0),
                method=method,
                raw_path=raw_path[:240],
                normalized_path=normalize_http_path(raw_path),
                query_keys=query_keys,
                body_keys=body_keys,
                request_content_type=req_ct,
                has_auth=has_auth,
                cookie_names=cookie_names,
                jwt_meta=jwt_meta,
                test_categories=categories,
                status_code=status_code,
                response_content_type=resp_ct,
                body_length=body_len,
                body_sha256=body_sha,
                set_cookie_names=surface.get("set_cookie_names") or [],
                location_path=surface.get("location_path") or "",
                technologies=surface.get("technologies") or {},
                discovered_paths=surface.get("discovered_paths") or [],
                discovered_forms=surface.get("discovered_forms") or [],
                discovered_js_endpoints=surface.get("discovered_js_endpoints") or [],
                discovered_hosts=surface.get("discovered_hosts") or [],
                error_indicators=surface.get("error_indicators") or [],
                title=surface.get("title") or "",
                up_artifact_id=up_artifact_id,
                down_artifact_id=down_artifact_id,
                source=source,
            )
        )
    return out


def build_wire_transaction_from_http(
    *,
    method: str,
    url: str,
    request_headers: dict[str, str] | None = None,
    query_keys: Iterable[str] = (),
    body_keys: Iterable[str] = (),
    request_body: bytes = b"",
    status_code: int | None = None,
    response_headers: dict[str, str] | None = None,
    response_multi_headers: list[tuple[str, str]] | None = None,
    response_body: bytes = b"",
    artifact_id: str | None = None,
    source: str = "http_tool",
) -> WireTransaction:
    """Build a WireTransaction directly from structured HTTP tool execution."""
    sp = urlsplit(str(url or ""))
    host = (sp.hostname or "").lower()
    port = sp.port or (443 if sp.scheme == "https" else 80)
    raw_path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
    qkeys = list(
        dict.fromkeys(
            [k[:64] for k, _ in parse_qsl(sp.query, keep_blank_values=True)]
            + [str(k)[:64] for k in query_keys if str(k).strip()]
        )
    )[:MAX_LIST_ITEMS]
    req_hdrs = {str(k).lower(): str(v) for k, v in (request_headers or {}).items()}
    req_ct = req_hdrs.get("content-type", "")[:100]
    bkeys = list(dict.fromkeys([str(k)[:64] for k in body_keys if str(k).strip()]))[:MAX_LIST_ITEMS]
    if not bkeys and request_body:
        bkeys = _extract_body_keys(request_body, req_ct)
    has_auth, cookie_names, jwt_meta = _extract_request_auth(req_hdrs)
    categories = _classify_request_categories(
        method=method,
        raw_path=raw_path,
        query_keys=qkeys,
        body_keys=bkeys,
        req_headers=req_hdrs,
        req_body=request_body,
    )
    resp_hdrs = {str(k).lower(): str(v) for k, v in (response_headers or {}).items()}
    multi = (
        [(str(k).lower(), str(v)) for k, v in response_multi_headers]
        if response_multi_headers is not None
        else list(resp_hdrs.items())
    )
    surface = parse_http_response_surface(
        headers=resp_hdrs,
        multi_headers=multi,
        body=response_body or b"",
        base_url=url,
    )
    return WireTransaction(
        host=host,
        port=int(port),
        method=str(method or "GET").upper(),
        raw_path=raw_path[:240],
        normalized_path=normalize_http_path(raw_path),
        query_keys=qkeys,
        body_keys=bkeys,
        request_content_type=req_ct,
        has_auth=has_auth,
        cookie_names=cookie_names,
        jwt_meta=jwt_meta,
        test_categories=categories,
        status_code=status_code,
        response_content_type=resp_hdrs.get("content-type", "")[:100],
        body_length=len(response_body or b""),
        body_sha256=hashlib.sha256(response_body).hexdigest()[:16] if response_body else "",
        set_cookie_names=surface.get("set_cookie_names") or [],
        location_path=surface.get("location_path") or "",
        technologies=surface.get("technologies") or {},
        discovered_paths=surface.get("discovered_paths") or [],
        discovered_forms=surface.get("discovered_forms") or [],
        discovered_js_endpoints=surface.get("discovered_js_endpoints") or [],
        discovered_hosts=surface.get("discovered_hosts") or [],
        error_indicators=surface.get("error_indicators") or [],
        title=surface.get("title") or "",
        down_artifact_id=artifact_id,
        source=source,
    )
