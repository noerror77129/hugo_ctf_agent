"""Observation-based progress signals.

A run makes progress when the *target* returns something it has not returned
before for the same request family -- not when the model finds a new way to
describe the same response.  These helpers are deliberately small, pure and
free of blackboard/model imports so both the blackboard snapshot and the
execution sink can share one definition.
"""
from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import parse_qsl, unquote_plus, urlsplit, urlunsplit

from .jsonutil import canonical_json, sha256_hex

# An ``action`` is ``(tool_id, arguments, result)`` where result is a plain
# dict (``ToolResult.model_dump(mode="json")``).

# Payload-grammar tiers.  When a target collapses whole payload classes into
# one error page (the classic "same 500 for every login attempt"), tier 1-4
# payloads are still *different attack dimensions* even though the response
# fingerprint is identical: `' OR 1=1--` (multi-row) and `' OR 1=1 LIMIT 1--`
# (single-row) can differ between crash and success while sharing one error
# body.  The family key therefore carries the tier, so the circuit breaker
# locks per tier and escalating the grammar always remains a fresh dimension
# instead of being counted as "same family, same result" churn.
TIER_NAMES = (
    "baseline",
    "quote_break",
    "sql_tautology",
    "sql_comment",
    "row_convergence",
    "stacked_union",
    "template_marker",
    "command_marker",
    "path_traversal",
)

_TAUTOLOGY = re.compile(r"\bor\s+1\s*=\s*1\b|\bor\s+'[^']*'\s*=\s*'|\|\|\s*1\s*=\s*1", re.I)
_COMMENT = re.compile(r"--|/\*|(^|\s)#")
_ROW_CONVERGENCE = re.compile(
    r"\blimit\s+1\b|\blimit\s+0\s*,\s*1\b|\btop\s+1\b|\brownum\b|\bfetch\s+first\b", re.I
)
_STACKED_UNION = re.compile(
    r"\bunion\s+(all\s+)?select\b|;\s*(select|insert|update|delete|drop|exec)\b|\bxp_\w+", re.I
)


def _value_tier(value: str) -> int:
    lowered = value.lower()
    tier = 0
    if "'" in value or '"' in value or "\\" in value:
        tier = max(tier, 1)
    if _TAUTOLOGY.search(value):
        tier = max(tier, 2)
    if _COMMENT.search(lowered):
        tier = max(tier, 3)
    if _ROW_CONVERGENCE.search(value):
        tier = max(tier, 4)
    if _STACKED_UNION.search(value):
        tier = max(tier, 5)
    if "{{" in value or "}}" in value or "${" in value or "<%" in value:
        tier = max(tier, 6)
    if "$(" in value or "`" in value:
        tier = max(tier, 7)
    if "../" in value or "..\\" in value:
        tier = max(tier, 8)
    return tier


def _walk_values(node: Any, out: list[str]) -> None:
    if isinstance(node, str):
        out.append(node)
        # Form/query bodies are frequently percent-encoded, which hides the
        # payload grammar from a literal quote/comment check.  Include the
        # decoded form as well; it never removes the original value.
        decoded = unquote_plus(node)
        if decoded != node:
            out.append(decoded)
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        out.append(str(node))
    elif isinstance(node, dict):
        for item in node.values():
            _walk_values(item, out)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _walk_values(item, out)


def payload_tier(arguments: Any) -> int:
    """Highest injection-grammar tier carried by the request's input values.

    Looks at params/json/multipart values, the raw body string and the URL
    query string.  A request with no payload markers is tier 0 (baseline).
    """
    args = arguments if isinstance(arguments, dict) else {}
    values: list[str] = []
    for key in ("params", "json", "multipart"):
        _walk_values(args.get(key), values)
    data = args.get("data")
    if isinstance(data, str):
        values.append(data)
        decoded = unquote_plus(data)
        if decoded != data:
            values.append(decoded)
    else:
        _walk_values(data, values)
    url = str(args.get("url") or args.get("base_url") or "")
    if url:
        query = urlsplit(url).query
        if query:
            values.append(query)
    return max((_value_tier(value) for value in values), default=0)


def payload_tier_name(arguments: Any) -> str:
    return TIER_NAMES[payload_tier(arguments)]



def request_endpoint(url: str) -> str:
    """Return scheme://host[:port]/path, dropping query and fragment.

    Query values usually carry the payload being varied; repetition is judged
    per endpoint, so they must not make two identical responses look distinct.
    """
    text = str(url or "")
    parsed = urlsplit(text)
    if parsed.scheme in {"http", "https"} and parsed.hostname:
        default_port = 443 if parsed.scheme == "https" else 80
        netloc = parsed.hostname.lower()
        if parsed.port is not None and parsed.port != default_port:
            netloc = f"{netloc}:{parsed.port}"
        return urlunsplit((parsed.scheme, netloc, parsed.path or "/", "", ""))
    return text.split("?", 1)[0]


def request_family(tool_id: str, arguments: Any) -> str:
    """Coarse action family: tool + method + endpoint + payload tier.

    Changing a query value, body field or payload encoding stays in the same
    family -- that is exactly the "different input, same dimension" churn a
    circuit breaker should stop.  Switching endpoint or method changes family,
    and so does escalating the injection-grammar tier (see :data:`TIER_NAMES`):
    the breaker locks per tier, so "one more variant of the same shape" is
    stopped while "add a comment / add row convergence" stays a live dimension.
    """
    args = arguments if isinstance(arguments, dict) else {}
    tool = str(tool_id or "")
    method = str(args.get("method") or "GET").upper()
    if tool in {"http.request", "http.download", "http.probe_paths"}:
        url = args.get("url") or args.get("base_url") or ""
        tier = payload_tier_name(args)
        return f"{tool}|{method}|{request_endpoint(str(url))}|{tier}"
    if tool == "artifact.read":
        return f"{tool}|{args.get('artifact_id') or ''}"
    if tool in {"tcp.exchange", "redis.command"}:
        return f"{tool}|{args.get('host') or ''}:{args.get('port') or ''}"
    if tool == "tcp.port_scan":
        return f"{tool}|{args.get('host') or ''}"
    return tool


def result_fingerprint(tool_id: str, result: Any) -> str:
    """Fingerprint of what an action observed, ignoring request echoes."""
    result = result if isinstance(result, dict) else {}
    metadata = result.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    tool = str(tool_id or "")
    error = result.get("error_code") or ""

    if tool == "http.request":
        return sha256_hex(
            canonical_json(
                {
                    "status": metadata.get("status_code"),
                    "body": metadata.get("body_sha256"),
                    "error": error,
                    "response_effects": response_effects(metadata),
                }
            )
        )[:16]
    if tool == "http.probe_paths":
        items = []
        for item in metadata.get("results") or []:
            if not isinstance(item, dict):
                continue
            items.append(
                {
                    "status": item.get("status"),
                    "length": item.get("length"),
                    "type": item.get("content_type"),
                    "error": item.get("error"),
                }
            )
        return sha256_hex(canonical_json(items))[:16]
    if tool == "artifact.read":
        return sha256_hex(
            canonical_json(
                {
                    "artifact": metadata.get("parent_artifact_id"),
                    "offset": metadata.get("offset_bytes"),
                    "limit": metadata.get("limit_bytes"),
                    "bytes": metadata.get("bytes_read"),
                }
            )
        )[:16]
    if tool == "http.download":
        return sha256_hex(
            canonical_json(
                {
                    "sha256": metadata.get("sha256"),
                    "bytes": metadata.get("size_bytes") or metadata.get("bytes_read"),
                    "error": error,
                }
            )
        )[:16]
    if tool == "tcp.port_scan":
        items = sorted(
            (int(item["port"]), str(item.get("state") or ""))
            for item in metadata.get("results") or []
            if isinstance(item, dict) and item.get("port") is not None
        )
        return sha256_hex(canonical_json(items))[:16]
    return sha256_hex(
        canonical_json(
            {
                "status": str(result.get("status") or ""),
                "error": error,
                "preview": str(result.get("preview") or "")[:200],
            }
        )
    )[:16]


def response_effects(metadata: dict[str, Any]) -> dict[str, Any]:
    """Use target response headers, never the merged request/response cookie jar."""
    headers = metadata.get("response_headers") or {}
    if not isinstance(headers, dict):
        return {}
    return {
        str(key).lower(): value
        for key, value in headers.items()
        if str(key).lower() in {"location", "set-cookie", "www-authenticate", "allow"}
    }


def information_signature(tool_id: str, result: Any) -> str | None:
    """A budget signal separate from raw evidence identity and input coverage.

    Identical error bodies at new paths do not replenish an experiment budget.
    New response-side effects are observations, not proof of authentication.
    Rotating cookie values alone do not create unlimited information gain.
    """
    if not isinstance(result, dict) or result.get("status") != "ok":
        return None
    metadata = result.get("metadata") or {}
    if not isinstance(metadata, dict):
        return None
    if tool_id == "http.request":
        if not metadata.get("body_sha256") or not result.get("raw_complete", True):
            return None
        effects = response_effects(metadata)
        if "set-cookie" in effects:
            cookies = effects["set-cookie"]
            cookies = cookies if isinstance(cookies, list) else [cookies]
            effects["set-cookie"] = sorted({
                str(value).split("=", 1)[0].strip() for value in cookies
            })
        return "info|http|" + sha256_hex(canonical_json({
            "status": metadata.get("status_code"),
            "body": metadata.get("body_sha256"),
            "effects": effects,
            "origin": urlsplit(str(metadata.get("final_url") or metadata.get("url") or "")).netloc,
        }))[:20]
    if tool_id == "http.probe_paths":
        # A batch of negative paths increases coverage, not actionable surface.
        hits = sorted({
            str(item.get("url") or item.get("path"))
            for item in metadata.get("results", [])
            if isinstance(item, dict) and isinstance(item.get("status"), int)
            and item["status"] not in {404, 410} and not item.get("error")
        })
        return "info|surface|" + sha256_hex(canonical_json(hits))[:20] if hits else None
    if tool_id == "tcp.port_scan":
        hits = sorted({
            int(item["port"]) for item in metadata.get("results", [])
            if isinstance(item, dict) and item.get("port") is not None
            and item.get("state") == "open"
        })
        return "info|ports|" + sha256_hex(canonical_json({
            "host": metadata.get("host"), "open": hits,
        }))[:20] if hits else None
    if tool_id in {"http.download", "tcp.exchange", "redis.command"}:
        return f"info|{tool_id}|{result_fingerprint(tool_id, result)}"
    # Reading, local computation and a new model description do not create
    # target information. Their useful outputs remain available as artifacts.
    return None


def observation_signature(tool_id: str, arguments: Any, result: Any) -> str | None:
    """Identity of an observation for progress accounting.

    Two requests in the same family that return the same status and body hash
    are the *same* observation, regardless of how the model describes them.
    Returns None for tools whose output is not a target observation.
    """
    result = result if isinstance(result, dict) else {}
    metadata = result.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    tool = str(tool_id or "")
    family = request_family(tool, arguments)

    if tool == "http.request":
        body = metadata.get("body_sha256")
        if not body:
            return None
        effects = sha256_hex(canonical_json(response_effects(metadata)))[:12]
        return f"obs|{family}|{metadata.get('status_code')}|{body}|{effects}"
    if tool == "http.probe_paths":
        items = []
        for item in metadata.get("results") or []:
            if not isinstance(item, dict):
                continue
            items.append(
                [
                    str(item.get("url") or item.get("path") or ""),
                    item.get("status"),
                    item.get("length"),
                    item.get("error"),
                ]
            )
        if not items:
            return None
        return f"obs|probe|{sha256_hex(canonical_json(items))[:16]}"
    if tool == "artifact.read":
        artifact = metadata.get("parent_artifact_id")
        if not artifact:
            return None
        return (
            f"obs|artifact|{artifact}|{metadata.get('offset_bytes')}"
            f"|{metadata.get('bytes_read')}"
        )
    if tool == "http.download":
        digest = metadata.get("sha256")
        if not digest:
            return None
        return f"obs|download|{digest}"
    if tool == "tcp.port_scan":
        host = str(
            (arguments if isinstance(arguments, dict) else {}).get("host") or ""
        ).strip().lower()
        open_ports = sorted(
            int(item["port"])
            for item in metadata.get("results") or []
            if isinstance(item, dict) and item.get("state") == "open"
        )
        if not host:
            return None
        return f"obs|scan|{host}|{sha256_hex(canonical_json(open_ports))[:16]}"
    return None


def http_observations(actions: Iterable[tuple[str, Any, Any]]) -> Iterable[dict[str, Any]]:
    for tool_id, arguments, result in actions:
        if str(tool_id) != "http.request":
            continue
        args = arguments if isinstance(arguments, dict) else {}
        payload = result if isinstance(result, dict) else {}
        metadata = payload.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        body = metadata.get("body_sha256")
        url = args.get("url") or metadata.get("url") or ""
        if not body or not url:
            continue
        method = str(args.get("method") or metadata.get("method") or "GET").upper()
        shape = sha256_hex(
            canonical_json(
                {
                    "method": method,
                    "url": str(url),
                    "params": args.get("params"),
                    "data": args.get("data"),
                    "json": args.get("json"),
                    "multipart": args.get("multipart"),
                }
            )
        )[:12]
        yield {
            "method": method,
            "url": str(url),
            "endpoint": request_endpoint(str(url)),
            "status": metadata.get("status_code"),
            "body_sha256": str(body),
            "shape": shape,
        }


def static_fallback_groups(
    actions: Iterable[tuple[str, Any, Any]], *, max_groups: int = 5
) -> list[dict[str, Any]]:
    """Group identical responses, including same-URL parameter variants.

    The previous implementation only compared *different URLs*, so a target
    that served one page for ``?action=a``, ``?action=b`` and ``?action=c``
    never looked like a fallback.  Grouping now keys on method + endpoint +
    status + body hash and counts distinct request shapes.
    """
    groups: dict[tuple[Any, Any, str], dict[str, Any]] = {}
    for item in http_observations(actions):
        key = (item["method"], item["status"], item["body_sha256"])
        group = groups.setdefault(
            key,
            {
                "method": item["method"],
                "status": item["status"],
                "body_sha256": item["body_sha256"],
                "endpoints": [],
                "urls": [],
                "shapes": set(),
            },
        )
        if item["endpoint"] not in group["endpoints"]:
            group["endpoints"].append(item["endpoint"])
        if item["url"] not in group["urls"]:
            group["urls"].append(item["url"])
        group["shapes"].add(item["shape"])

    result = []
    for group in groups.values():
        variants = len(group["shapes"])
        # Two shapes on one endpoint (?action=a/b/c) or the same body on two
        # different endpoints are both the same static page.
        if variants < 2 and len(group["endpoints"]) < 2:
            continue
        result.append(
            {
                "method": group["method"],
                "endpoint": group["endpoints"][0],
                "endpoints": group["endpoints"][:8],
                "status": group["status"],
                "body_sha256": group["body_sha256"][:12],
                "urls": group["urls"][:8],
                "variants": variants,
                "count": variants,
                "interpretation": "response_equivalence_only",
                "hypothesis_status": "inconclusive",
            }
        )
    result.sort(key=lambda item: (-item["variants"], str(item["endpoint"])))
    return result[:max_groups]


def family_repeats(
    actions: Iterable[tuple[str, Any, Any]],
) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = {}
    for tool_id, arguments, result in actions:
        family = request_family(tool_id, arguments)
        fingerprint = result_fingerprint(tool_id, result)
        family_counts = counts.setdefault(family, {})
        family_counts[fingerprint] = family_counts.get(fingerprint, 0) + 1
    return counts


def locked_families(
    actions: Iterable[tuple[str, Any, Any]], threshold: int
) -> list[dict[str, Any]]:
    if threshold <= 0:
        return []
    counts = family_repeats(actions)
    locked = []
    for family, fingerprints in counts.items():
        fingerprint, repeats = max(fingerprints.items(), key=lambda item: item[1])
        if repeats >= threshold:
            locked.append(
                {
                    "family": family,
                    "repeats": repeats,
                    "fingerprint": fingerprint,
                }
            )
    locked.sort(key=lambda item: -int(item["repeats"]))
    return locked[:5]


def family_repeat_count(
    actions: Iterable[tuple[str, Any, Any]],
    tool_id: str,
    arguments: Any,
    fingerprint: str,
) -> int:
    family = request_family(tool_id, arguments)
    count = 0
    for prior_tool, prior_arguments, result in actions:
        if request_family(prior_tool, prior_arguments) != family:
            continue
        if result_fingerprint(prior_tool, result) == fingerprint:
            count += 1
    return count


def family_locked(
    actions: Iterable[tuple[str, Any, Any]],
    tool_id: str,
    arguments: Any,
    threshold: int,
) -> dict[str, Any] | None:
    if threshold <= 0:
        return None
    family = request_family(tool_id, arguments)
    counts: dict[str, int] = {}
    for prior_tool, prior_arguments, result in actions:
        if request_family(prior_tool, prior_arguments) != family:
            continue
        fingerprint = result_fingerprint(prior_tool, result)
        counts[fingerprint] = counts.get(fingerprint, 0) + 1
    if not counts:
        return None
    fingerprint, repeats = max(counts.items(), key=lambda item: item[1])
    if repeats < threshold:
        return None
    return {"family": family, "repeats": repeats, "fingerprint": fingerprint}


# Application-layer silence is not direction evidence.  A target can keep
# accepting TCP while the service behind it is stalled, or a reused benchmark
# instance can degrade after many long sessions.  These helpers separate
# "the target did not answer now" from "the tested hypothesis is false".

_UNRESPONSIVE_CODES = {"timeout", "read_timeout", "connect_timeout"}


def _http_url_observation(
    arguments: Any, result: Any
) -> tuple[str, str, bool, bool, str]:
    """Return (host, label, unresponsive, responded, error) for one HTTP action."""
    args = arguments if isinstance(arguments, dict) else {}
    payload = result if isinstance(result, dict) else {}
    metadata = payload.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    url = str(args.get("url") or args.get("base_url") or metadata.get("final_url") or "")
    host = str(urlsplit(url).hostname or "").lower()
    if not host:
        return "", "", False, False, ""
    label = request_endpoint(url)
    error = str(payload.get("error_code") or "")
    unresponsive = payload.get("status") == "timeout" or error in _UNRESPONSIVE_CODES
    responded = payload.get("status") == "ok" and bool(
        metadata.get("status_code") is not None
        or metadata.get("body_sha256")
        or metadata.get("bytes_read")
        or metadata.get("sha256")
    )
    return host, label, unresponsive, responded, error


def unresponsive_hosts(
    actions: Iterable[tuple[str, Any, Any]],
    *,
    max_actions: int = 60,
    min_targets: int = 3,
) -> dict[str, dict[str, Any]]:
    """Per-host application-layer silence ledger.

    A multi-step exploit often ends with repeated timeouts or zero-byte reads
    on several endpoints and ports of the same host.  That pattern is also
    what a degraded/stalled instance looks like, so it must not be recorded as
    evidence that the *direction* is dead.  This ledger keeps the last outcome
    per target (so a later successful response clears it) and marks a host as
    ``degraded`` when at least ``min_targets`` distinct targets are silent and
    either two tool families (HTTP/TCP) are affected or the count is one above
    the minimum.  The caller decides how to surface it; the signal itself is
    target-agnostic and contains no challenge-specific knowledge.
    """
    recent = list(actions)[-max_actions:] if max_actions > 0 else list(actions)
    latest: dict[str, dict[str, Any]] = {}

    def note(key: str, host: str, family: str, label: str, silent: bool,
             responded: bool, error: str) -> None:
        if not key or not host:
            return
        entry = latest.setdefault(
            key,
            {"host": host, "family": family, "target": label,
             "unresponsive": False, "error": ""},
        )
        if responded:
            entry["unresponsive"] = False
            entry["error"] = ""
        elif silent:
            entry["unresponsive"] = True
            entry["error"] = error

    for tool_id, arguments, result in recent:
        tool = str(tool_id or "")
        payload = result if isinstance(result, dict) else {}
        metadata = payload.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}

        if tool in {"http.request", "http.download"}:
            host, label, silent, responded, error = _http_url_observation(
                arguments, payload
            )
            note(f"http|{label}", host, "http", label, silent, responded, error)

        elif tool == "http.probe_paths":
            args = arguments if isinstance(arguments, dict) else {}
            base = str(args.get("base_url") or args.get("url") or "")
            base_host = str(urlsplit(base).hostname or "").lower()
            for item in metadata.get("results") or []:
                if not isinstance(item, dict):
                    continue
                item_url = str(item.get("url") or "")
                if not item_url and item.get("path"):
                    item_url = base.rstrip("/") + "/" + str(item["path"]).lstrip("/")
                if not item_url:
                    continue
                label = request_endpoint(item_url)
                host = str(urlsplit(item_url).hostname or base_host).lower()
                error = str(item.get("error") or "")
                silent = "timeout" in error.lower()
                responded = item.get("status") is not None and not error
                note(f"http|{label}", host, "http", label, silent, responded, error)

        elif tool in {"tcp.exchange", "redis.command"}:
            args = arguments if isinstance(arguments, dict) else {}
            host = str(metadata.get("host") or args.get("host") or "").lower()
            port = metadata.get("port") or args.get("port")
            if not host or port is None:
                continue
            label = f"{host}:{int(port)}"
            error = str(payload.get("error_code") or "")
            bytes_read = int(metadata.get("bytes_read") or 0)
            silent = (
                payload.get("status") == "timeout"
                and error in _UNRESPONSIVE_CODES
                and bytes_read == 0
            )
            responded = payload.get("status") == "ok"
            note(f"tcp|{label}", host, "tcp", label, silent, responded, error)

    grouped: dict[str, dict[str, Any]] = {}
    for entry in latest.values():
        if not entry["unresponsive"]:
            continue
        bucket = grouped.setdefault(
            entry["host"],
            {"host": entry["host"], "targets": set(), "families": set(),
             "errors": set()},
        )
        bucket["targets"].add(entry["target"])
        bucket["families"].add(entry["family"])
        if entry["error"]:
            bucket["errors"].add(entry["error"])

    result: dict[str, dict[str, Any]] = {}
    for host, bucket in grouped.items():
        targets = sorted(bucket["targets"])
        families = sorted(bucket["families"])
        count = len(targets)
        result[host] = {
            "host": host,
            "count": count,
            "targets": targets[:8],
            "families": families,
            "errors": sorted(bucket["errors"]),
            # One endpoint retried five times is one target, not an instance
            # signal; three targets across two families, or four targets of
            # one family, is enough to ask for a health check first.
            "degraded": count >= min_targets
            and (len(families) >= 2 or count >= min_targets + 1),
        }
    return result


def _body_kind(arguments: Any) -> str:
    args = arguments if isinstance(arguments, dict) else {}
    if args.get("json") is not None:
        return "json"
    data = args.get("data")
    if data is not None:
        return "form" if isinstance(data, str) and "=" in data else "raw"
    if args.get("multipart") is not None:
        return "multipart"
    if args.get("params"):
        return "query"
    return "none"


def input_surface_controls(
    actions: Iterable[tuple[str, Any, Any]],
    *,
    max_actions: int = 60,
    min_classes: int = 2,
    max_groups: int = 3,
) -> list[dict[str, Any]]:
    """Endpoints where several *different* input classes share one response.

    A group of equal error responses is a control experiment: it rules out the
    input classes that were tried, but says nothing about the next class.  This
    is precisely the situation where a direction looks "exhausted" while a
    result-set convergence or response-shape change remains untested.  Input
    classes combine the payload-grammar tier with the body kind, so a benign
    GET, a quote payload and a convergence payload are three classes even when
    all return the same 500 body.
    """
    recent = list(actions)[-max_actions:] if max_actions > 0 else list(actions)
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for tool_id, arguments, result in recent:
        tool = str(tool_id or "")
        if tool not in {"http.request", "http.download"}:
            continue
        args = arguments if isinstance(arguments, dict) else {}
        payload = result if isinstance(result, dict) else {}
        metadata = payload.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        url = str(
            args.get("url") or args.get("base_url") or metadata.get("final_url") or ""
        )
        if not url:
            continue
        method = str(args.get("method") or "GET").upper()
        endpoint = request_endpoint(url)
        key = (tool, endpoint)
        group = groups.setdefault(
            key,
            {"tool_id": tool, "endpoint": endpoint, "by_fingerprint": {}},
        )
        input_class = f"{payload_tier_name(args)}|{_body_kind(args)}|{method}"
        fingerprint = result_fingerprint(tool, payload)
        bucket = group["by_fingerprint"].setdefault(
            fingerprint, {"classes": set(), "statuses": set(), "errors": set(),
                          "methods": set()}
        )
        bucket["classes"].add(input_class)
        bucket["methods"].add(method)
        status = metadata.get("status_code")
        if isinstance(status, int):
            bucket["statuses"].add(status)
        if payload.get("error_code"):
            bucket["errors"].add(str(payload["error_code"]))

    controls: list[dict[str, Any]] = []
    for group in groups.values():
        for fingerprint, bucket in group["by_fingerprint"].items():
            classes = len(bucket["classes"])
            if classes < min_classes:
                continue
            statuses = sorted(bucket["statuses"])
            if not (
                any(status >= 400 for status in statuses)
                or bucket["errors"]
            ):
                continue
            controls.append(
                {
                    "tool_id": group["tool_id"],
                    "methods": sorted(bucket["methods"]),
                    "endpoint": group["endpoint"],
                    "classes": classes,
                    "input_classes": sorted(bucket["classes"])[:8],
                    "statuses": statuses,
                    "errors": sorted(bucket["errors"])[:4],
                    "fingerprint": fingerprint,
                }
            )
    controls.sort(key=lambda item: (-int(item["classes"]), str(item["endpoint"])))
    return controls[:max_groups]


# Generic file-target classes.  These are coverage dimensions, not file names:
# the model still chooses which representative path to test in each class.
FILE_TARGET_CLASSES = (
    "system_file",
    "log_file",
    "source_code",
    "flag_common",
    "other",
)

FILE_ENCODING_CLASSES = ("plain", "absolute", "nested_dot", "encoded", "none")

_FILE_PARAM_KEYS = {
    "file", "filename", "path", "page", "lang", "language", "include",
    "template", "view", "load", "read", "download", "doc", "document",
    "log", "dir", "source",
}


def file_target_class(value: str) -> str:
    """Classify one file-like input value into a generic target class."""
    text = unquote_plus(str(value or "")).lower()
    if (
        "/var/log/" in text
        or text.endswith(".log")
        or "access.log" in text
        or "error.log" in text
    ):
        return "log_file"
    if any(
        item in text
        for item in ("/etc/", "/proc/", "/var/log/", "win.ini", "boot.ini",
                     "system32", "/root/", "/home/")
    ):
        return "system_file"
    if any(item in text for item in ("flag", "challenge", "secret")):
        return "flag_common"
    if any(
        item in text
        for item in ("config", "index", "app", "www", "backup", "source",
                     "include", "template", ".php", ".py", ".js", ".conf",
                     ".env", ".ini", ".yml", ".yaml", ".bak", ".zip", ".tar",
                     ".sql", ".json", ".xml")
    ):
        return "source_code"
    return "other"


def file_encoding_class(value: str) -> str:
    """Classify traversal/encoding style without naming a payload.

    ``plain`` is a literal ``../``; ``absolute`` is a rooted path;
    ``nested_dot`` covers nested-dot forms such as ``....//``; ``encoded``
    covers percent/double-encoded dots or slashes.  These are the generic
    encoding dimensions a file-inclusion input must cover before the target
    class is called exhausted.
    """
    text = unquote_plus(str(value or "")).lower()
    raw = str(value or "").lower()
    if (
        "%2e" in raw or "%252e" in raw or "%2f" in raw or "%252f" in raw
        or "..%2f" in raw or "..%5c" in raw
    ):
        return "encoded"
    if "....//" in text or "....\\" in text or "..././" in text or "..;/" in text:
        return "nested_dot"
    if text.startswith("/") or text.startswith("\\") or (
        len(text) > 2 and text[1] == ":" and text[2] in {"/", "\\"}
    ):
        return "absolute"
    if "../" in text or "..\\" in text:
        return "plain"
    return "none"


def _file_params(arguments: Any) -> list[tuple[str, str]]:
    args = arguments if isinstance(arguments, dict) else {}
    found: list[tuple[str, str]] = []

    def add(item: Any) -> None:
        if not isinstance(item, dict):
            return
        for key, value in item.items():
            if str(key).lower() in _FILE_PARAM_KEYS:
                found.append((str(key).lower(), str(value)))

    url = str(args.get("url") or args.get("base_url") or "")
    for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if key.lower() in _FILE_PARAM_KEYS:
            found.append((key.lower(), value))
    add(args.get("params"))
    data = args.get("data")
    if isinstance(data, str):
        for key, value in parse_qsl(data, keep_blank_values=True):
            if key.lower() in _FILE_PARAM_KEYS:
                found.append((key.lower(), value))
    else:
        add(data)
    return found


def file_target_coverage(
    actions: Iterable[tuple[str, Any, Any]],
    *,
    max_actions: int = 200,
) -> list[dict[str, Any]]:
    """Coverage of file-like inputs by generic target class.

    A confirmed arbitrary-file-read primitive (for example, a system file)
    does not mean the *other* target classes were tested.  This ledger counts
    which classes were attempted and which responses differed from the
    dominant baseline, so the planner can choose one representative per
    untested class instead of repeating depth/encoding variants of the class
    that already worked.  It records class names and counts only; it never
    embeds a challenge-specific path.
    """
    recent = list(actions)[-max_actions:] if max_actions > 0 else list(actions)
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for tool_id, arguments, result in recent:
        tool = str(tool_id or "")
        if tool not in {"http.request", "http.download"}:
            continue
        args = arguments if isinstance(arguments, dict) else {}
        payload = result if isinstance(result, dict) else {}
        metadata = payload.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        url = str(args.get("url") or args.get("base_url") or metadata.get("final_url") or "")
        if not url:
            continue
        endpoint = request_endpoint(url)
        fingerprint = result_fingerprint(tool, payload)
        preview = str(payload.get("preview") or "")
        status = metadata.get("status_code")
        for key, value in _file_params(args):
            group = groups.setdefault(
                (endpoint, key),
                {"endpoint": endpoint, "param": key, "classes": {}},
            )
            target_class = file_target_class(value)
            encoding = file_encoding_class(value)
            bucket = group["classes"].setdefault(
                target_class,
                {"values": set(), "fingerprints": {}, "statuses": set(),
                 "flag_like": False, "encodings": {}},
            )
            bucket["values"].add(value)
            bucket["fingerprints"][fingerprint] = (
                bucket["fingerprints"].get(fingerprint, 0) + 1
            )
            enc_bucket = bucket["encodings"].setdefault(
                encoding, {"values": set(), "fingerprints": {}}
            )
            enc_bucket["values"].add(value)
            enc_bucket["fingerprints"][fingerprint] = (
                enc_bucket["fingerprints"].get(fingerprint, 0) + 1
            )
            if isinstance(status, int):
                bucket["statuses"].add(status)
            if "flag{" in preview.lower():
                bucket["flag_like"] = True

    result_rows: list[dict[str, Any]] = []
    for group in groups.values():
        total_fingerprints: dict[str, int] = {}
        for bucket in group["classes"].values():
            for fingerprint, count in bucket["fingerprints"].items():
                total_fingerprints[fingerprint] = (
                    total_fingerprints.get(fingerprint, 0) + count
                )
        if not total_fingerprints:
            continue
        # Prefer the benign/'other' class as the comparison baseline.  A file
        # class whose response happens to be the majority (for example, the
        # only responses collected so far) must not become its own baseline.
        baseline_bucket = group["classes"].get("other")
        baseline_fingerprints = (
            baseline_bucket["fingerprints"]
            if baseline_bucket and baseline_bucket["fingerprints"]
            else total_fingerprints
        )
        dominant = max(baseline_fingerprints, key=baseline_fingerprints.get)
        classes: dict[str, dict[str, Any]] = {}
        confirmed: list[str] = []
        tried_total = 0
        for name, bucket in group["classes"].items():
            tried_total += sum(bucket["fingerprints"].values())
            hits = sum(
                count for fingerprint, count in bucket["fingerprints"].items()
                if fingerprint != dominant
            )
            encodings: dict[str, dict[str, int]] = {}
            for enc_name, enc_bucket in bucket["encodings"].items():
                encodings[enc_name] = {
                    "tried": sum(enc_bucket["fingerprints"].values()),
                    "hits": sum(
                        count
                        for fingerprint, count in enc_bucket["fingerprints"].items()
                        if fingerprint != dominant
                    ),
                }
            classes[name] = {
                "tried": sum(bucket["fingerprints"].values()),
                "distinct": len(bucket["values"]),
                "hits": hits,
                "statuses": sorted(bucket["statuses"]),
                "flag_like": bucket["flag_like"],
                "encodings": encodings,
                "untested_encodings": [
                    item for item in FILE_ENCODING_CLASSES
                    if item not in encodings
                ],
            }
            if hits or bucket["flag_like"]:
                confirmed.append(name)
        untested = [name for name in FILE_TARGET_CLASSES if name not in classes]
        result_rows.append(
            {
                "endpoint": group["endpoint"],
                "param": group["param"],
                "classes": classes,
                "confirmed_classes": sorted(confirmed),
                "untested": untested,
                "tried_total": tried_total,
            }
        )
    result_rows.sort(
        key=lambda item: (
            -len(item["confirmed_classes"]),
            -int(bool(item["untested"])),
            -item["tried_total"],
        )
    )
    return result_rows[:6]
