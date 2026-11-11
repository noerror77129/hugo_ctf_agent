"""Observation-based progress signals.

A run makes progress when the *target* returns something it has not returned
before for the same request family -- not when the model finds a new way to
describe the same response.  These helpers are deliberately small, pure and
free of blackboard/model imports so both the blackboard snapshot and the
execution sink can share one definition.
"""
from __future__ import annotations

from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

from .jsonutil import canonical_json, sha256_hex

# An ``action`` is ``(tool_id, arguments, result)`` where result is a plain
# dict (``ToolResult.model_dump(mode="json")``).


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
    """Coarse action family: tool + method + endpoint.

    Changing a query value, body field or payload encoding stays in the same
    family -- that is exactly the "different input, same dimension" churn a
    circuit breaker should stop.  Switching endpoint or method changes family.
    """
    args = arguments if isinstance(arguments, dict) else {}
    tool = str(tool_id or "")
    method = str(args.get("method") or "GET").upper()
    if tool in {"http.request", "http.download", "http.probe_paths"}:
        url = args.get("url") or args.get("base_url") or ""
        return f"{tool}|{method}|{request_endpoint(str(url))}"
    if tool == "artifact.read":
        return f"{tool}|{args.get('artifact_id') or ''}"
    if tool in {"tcp.exchange", "redis.command"}:
        return f"{tool}|{args.get('host') or ''}:{args.get('port') or ''}"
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
    return sha256_hex(
        canonical_json(
            {
                "status": str(result.get("status") or ""),
                "error": error,
                "preview": str(result.get("preview") or "")[:200],
            }
        )
    )[:16]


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
        return f"obs|{family}|{metadata.get('status_code')}|{body}"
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
