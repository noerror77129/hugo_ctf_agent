"""Safe host-side staging and sample-flag tainting for official challenge handouts.

Downloads platform-provided challenge files (source archives, WAR/JAR packages,
ELF binaries, libc, offline crypto/reverse artifacts, and challenge.md) into a
cached host directory with strict path-traversal and size guards so the workbench
sandbox can bind-mount them read-only at ``/workspace/handout``.
"""
from __future__ import annotations

import json
import logging
import re
import stat
import struct
import tarfile
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

from ..jsonutil import sha256_hex
from ..redaction import redact_text
from .base import platform_session_key

logger = logging.getLogger(__name__)

MAX_HANDOUT_FILES = 64
MAX_HANDOUT_FILE_BYTES = 268_435_456   # 256 MiB per file (covers large src/WAR archives)
MAX_HANDOUT_TOTAL_BYTES = 536_870_912  # 512 MiB total per challenge
MAX_SAMPLE_SCAN_BYTES = 262_144        # 256 KiB text scan for sample/placeholder flags
MAX_CHALLENGE_MD_CHARS = 6000
MAX_UNPACK_FILES_PER_ARCHIVE = 1500
MAX_UNPACK_SINGLE_FILE_BYTES = 67_108_864   # 64 MiB
MAX_UNPACK_ARCHIVE_BYTES = 134_217_728      # 128 MiB
MAX_UNPACK_TOTAL_BYTES = 268_435_456        # 256 MiB
MAX_HANDOUT_MAP_CHARS = 2800

_NOISE_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv", ".idea", ".vscode"})
_LANG_BY_EXT = {
    ".py": "python",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".php": "php",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".rs": "rust",
    ".rb": "ruby",
    ".sh": "shell",
    ".sql": "sql",
    ".html": "html",
    ".sol": "solidity",
}
_KEY_ENTRY_NAMES = frozenset(
    {
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "package.json",
        "requirements.txt",
        "pyproject.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "makefile",
        "cmakelists.txt",
        "nginx.conf",
        "app.py",
        "main.py",
        "server.py",
        "manage.py",
        "main.go",
        "index.php",
        "index.js",
        "server.js",
        "app.js",
        "challenge.md",
        "readme.md",
    }
)
_ELF_MACHINES = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    8: "mips",
    243: "riscv",
}

# Flag-like placeholders inside handouts (e.g. flag{test}, ctf{...}, DASCTF{...})
_SAMPLE_FLAG_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9_-]{1,20}\{[^\s{}]{4,160}\}")
_TEXT_EXTS = frozenset(
    {
        ".txt",
        ".md",
        ".py",
        ".c",
        ".h",
        ".cpp",
        ".go",
        ".java",
        ".js",
        ".ts",
        ".php",
        ".rb",
        ".sh",
        ".yml",
        ".yaml",
        ".json",
        ".xml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".dockerfile",
        "",
    }
)


def safe_relative_handout_path(raw_path: str) -> Path | None:
    """Validate a remote handout path against traversal, absolute paths, and NUL bytes."""
    text = str(raw_path or "").strip()
    if not text or "\x00" in text or "\\" in text:
        return None
    posix = PurePosixPath(text)
    if posix.is_absolute():
        return None
    parts = [p for p in posix.parts if p not in ("", ".")]
    if not parts:
        return None
    for part in parts:
        if part == ".." or part.startswith(".ctf") or "\n" in part or "\r" in part:
            return None
    return Path(*parts)


def extract_sample_flags_from_dir(handout_dir: Path) -> list[str]:
    """Scan small text handout files for placeholder/sample flags to taint against false submission."""
    found: set[str] = set()
    if not handout_dir.is_dir():
        return []
    for path in sorted(handout_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if path.name.startswith("."):
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size <= 0 or size > MAX_SAMPLE_SCAN_BYTES:
            continue
        suffix = path.suffix.lower()
        name_lower = path.name.lower()
        if suffix not in _TEXT_EXTS and not name_lower.startswith(("dockerfile", "flag", "readme", "challenge")):
            continue
        try:
            blob = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in blob[:1024]:
            continue
        text = blob.decode("utf-8", errors="ignore")
        for match in _SAMPLE_FLAG_RE.finditer(text):
            val = match.group(0).strip()
            if val:
                found.add(val)
        # Also taint raw single-line non-empty contents of files explicitly named flag*
        if "flag" in name_lower and size <= 512:
            stripped = text.strip()
            if stripped and "\n" not in stripped and len(stripped) >= 6:
                found.add(stripped)
    return sorted(found)[:128]


def _read_challenge_md(handout_dir: Path) -> str:
    for cand in (handout_dir / "challenge.md", handout_dir / "README.md"):
        if cand.is_file() and not cand.is_symlink():
            try:
                raw = cand.read_bytes()[:16_384]
                if b"\x00" not in raw[:512]:
                    return redact_text(raw.decode("utf-8", errors="replace")).strip()[
                        :MAX_CHALLENGE_MD_CHARS
                    ]
            except OSError:
                continue
    return ""


def _archive_kind(path: Path) -> str | None:
    lower = path.name.lower()
    if lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar")):
        return "tar"
    if lower.endswith((".zip", ".jar", ".war")):
        return "zip"
    return None


def _archive_stem(path: Path) -> str:
    name = path.name
    for suf in (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tbz2", ".txz", ".tar", ".zip", ".jar", ".war"):
        if name.lower().endswith(suf):
            name = name[: -len(suf)]
            break
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return (cleaned or "archive")[:48]


def _copy_bounded_stream(src, dest: Path, max_single: int, remaining_budget: int) -> tuple[int, bool]:
    """Stream-copy into dest without exceeding size caps. Returns (written, hit_limit)."""
    limit = min(max_single, remaining_budget)
    if limit <= 0:
        return 0, True
    dest.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with dest.open("wb") as out:
        while True:
            chunk = src.read(65536)
            if not chunk:
                break
            if written + len(chunk) > limit:
                return written, True
            out.write(chunk)
            written += len(chunk)
    return written, False


def auto_unpack_handout_archives(handout_dir: Path) -> list[dict[str, Any]]:
    """Safely unpack top-level archives into ``handout/_unpacked/<stem>/`` with anti-zip-slip & bomb caps."""
    if not handout_dir.is_dir():
        return []
    unpack_base = handout_dir / "_unpacked"
    results: list[dict[str, Any]] = []
    total_written = 0
    resolved_handout = handout_dir.resolve()

    candidates = [
        p
        for p in sorted(handout_dir.iterdir())
        if p.is_file() and not p.is_symlink() and not p.name.startswith(".") and _archive_kind(p)
    ]
    for arch in candidates:
        kind = _archive_kind(arch)
        stem = _archive_stem(arch)
        dest_dir = unpack_base / stem
        if dest_dir.is_dir() and any(dest_dir.iterdir()):
            results.append(
                {
                    "archive": arch.name,
                    "unpacked_to": f"_unpacked/{stem}",
                    "cached": True,
                }
            )
            continue
        if total_written >= MAX_UNPACK_TOTAL_BYTES:
            results.append({"archive": arch.name, "skipped": "total_unpack_cap"})
            continue

        arch_written = 0
        files_extracted = 0
        truncated = False
        unsafe_skipped = 0
        try:
            dest_dir.mkdir(parents=True, exist_ok=True)
            resolved_dest_root = dest_dir.resolve()
            resolved_dest_root.relative_to(resolved_handout)

            if kind == "zip":
                with zipfile.ZipFile(arch, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        mode = (info.external_attr >> 16) & 0xFFFF
                        if stat.S_ISLNK(mode):
                            unsafe_skipped += 1
                            continue
                        rel = safe_relative_handout_path(info.filename)
                        if rel is None:
                            unsafe_skipped += 1
                            continue
                        target = (dest_dir / rel).resolve()
                        try:
                            target.relative_to(resolved_dest_root)
                        except ValueError:
                            unsafe_skipped += 1
                            continue
                        if files_extracted >= MAX_UNPACK_FILES_PER_ARCHIVE:
                            truncated = True
                            break
                        rem = min(
                            MAX_UNPACK_ARCHIVE_BYTES - arch_written,
                            MAX_UNPACK_TOTAL_BYTES - total_written,
                        )
                        if rem <= 0 or info.file_size > MAX_UNPACK_SINGLE_FILE_BYTES:
                            truncated = True
                            continue
                        with zf.open(info, "r") as stream:
                            w, hit = _copy_bounded_stream(
                                stream, target, MAX_UNPACK_SINGLE_FILE_BYTES, rem
                            )
                        if hit:
                            try:
                                target.unlink(missing_ok=True)
                            except OSError:
                                pass
                            truncated = True
                            break
                        arch_written += w
                        total_written += w
                        files_extracted += 1
            elif kind == "tar":
                with tarfile.open(arch, "r:*") as tf:
                    for member in tf.getmembers():
                        if member.isdir():
                            continue
                        if not member.isfile() or member.issym() or member.islnk() or member.isdev():
                            unsafe_skipped += 1
                            continue
                        rel = safe_relative_handout_path(member.name)
                        if rel is None:
                            unsafe_skipped += 1
                            continue
                        target = (dest_dir / rel).resolve()
                        try:
                            target.relative_to(resolved_dest_root)
                        except ValueError:
                            unsafe_skipped += 1
                            continue
                        if files_extracted >= MAX_UNPACK_FILES_PER_ARCHIVE:
                            truncated = True
                            break
                        rem = min(
                            MAX_UNPACK_ARCHIVE_BYTES - arch_written,
                            MAX_UNPACK_TOTAL_BYTES - total_written,
                        )
                        if rem <= 0 or member.size > MAX_UNPACK_SINGLE_FILE_BYTES:
                            truncated = True
                            continue
                        stream = tf.extractfile(member)
                        if stream is None:
                            continue
                        with stream:
                            w, hit = _copy_bounded_stream(
                                stream, target, MAX_UNPACK_SINGLE_FILE_BYTES, rem
                            )
                        if hit:
                            try:
                                target.unlink(missing_ok=True)
                            except OSError:
                                pass
                            truncated = True
                            break
                        arch_written += w
                        total_written += w
                        files_extracted += 1
            results.append(
                {
                    "archive": arch.name,
                    "unpacked_to": f"_unpacked/{stem}",
                    "files": files_extracted,
                    "bytes": arch_written,
                    "truncated": truncated,
                    "unsafe_skipped": unsafe_skipped,
                }
            )
        except Exception as exc:
            logger.debug("auto_unpack skipped for %s: %s", arch.name, exc)
            results.append({"archive": arch.name, "error": type(exc).__name__})
    return results


def _classify_magic(path: Path) -> str | None:
    try:
        with path.open("rb") as fh:
            head = fh.read(64)
    except OSError:
        return None
    if len(head) >= 20 and head[:4] == b"\x7fELF":
        bits = "64" if head[4] == 2 else "32"
        endian = "<" if head[5] == 1 else ">"
        e_type = struct.unpack(f"{endian}H", head[16:18])[0]
        e_mach = struct.unpack(f"{endian}H", head[18:20])[0]
        arch = _ELF_MACHINES.get(e_mach, f"mach{e_mach}")
        pie = "PIE/DYN" if e_type == 3 else "EXEC" if e_type == 2 else f"t{e_type}"
        return f"elf{bits}({arch},{pie})"
    if head[:2] == b"MZ":
        return "pe"
    if head[:16] == b"SQLite format 3\x00":
        return "sqlite"
    if head[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"}:
        return "pcap"
    if head[:4] == b"PK\x03\x04":
        return "zip/jar"
    return None


def build_handout_map(
    handout_dir: Path,
    unpacked_summary: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a deterministic, bounded (<=2.8KB) structural map of staged & unpacked handouts."""
    if not handout_dir.is_dir():
        return {}
    lang_counts: Counter[str] = Counter()
    binaries: list[dict[str, Any]] = []
    key_entries: list[str] = []
    tree_entries: list[str] = []
    total_files = 0

    for path in sorted(handout_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(handout_dir)
        parts = rel.parts
        if any(p.startswith(".") and p != "_unpacked" for p in parts):
            continue
        if any(p in _NOISE_DIRS for p in parts):
            continue
        total_files += 1
        rel_str = rel.as_posix()
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        ext = path.suffix.lower()
        name_lower = path.name.lower()
        if ext in _LANG_BY_EXT:
            lang_counts[_LANG_BY_EXT[ext]] += 1
        if name_lower in _KEY_ENTRY_NAMES and len(key_entries) < 20:
            key_entries.append(rel_str)
        magic = _classify_magic(path) if ext not in _LANG_BY_EXT else None
        if magic and magic != "zip/jar" and len(binaries) < 12:
            binaries.append({"path": rel_str, "kind": magic, "bytes": size})
        if len(tree_entries) < 60:
            tag = f" [{magic}]" if magic else ""
            tree_entries.append(f"{rel_str} ({size}B){tag}")

    payload: dict[str, Any] = {
        "total_files": total_files,
        "languages": dict(lang_counts.most_common(10)),
        "key_entries": key_entries,
        "binaries_and_data": binaries,
        "unpacked_archives": list(unpacked_summary or [])[:8],
        "tree_preview": tree_entries,
    }

    def _utf8_size(obj: dict[str, Any]) -> int:
        return len(json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    while _utf8_size(payload) > MAX_HANDOUT_MAP_CHARS and len(payload["tree_preview"]) > 15:
        payload["tree_preview"] = payload["tree_preview"][: max(15, len(payload["tree_preview"]) - 10)]
    if _utf8_size(payload) > MAX_HANDOUT_MAP_CHARS:
        payload["tree_preview"] = [s[:140] for s in payload["tree_preview"][:12]]
        payload["key_entries"] = [s[:140] for s in payload["key_entries"][:10]]
    # Hard UTF-8 byte ceiling guarantee even under long CJK / deeply nested filenames
    while _utf8_size(payload) > MAX_HANDOUT_MAP_CHARS:
        if payload["tree_preview"]:
            payload["tree_preview"].pop()
        elif payload["key_entries"]:
            payload["key_entries"].pop()
        elif payload["binaries_and_data"]:
            payload["binaries_and_data"].pop()
        elif payload["unpacked_archives"]:
            payload["unpacked_archives"].pop()
        else:
            break
    return payload


def _build_manifest_result(
    *,
    handout_dir: Path | None,
    files: list[dict[str, Any]],
    skipped: list[str],
) -> dict[str, Any]:
    non_brief_files = [
        f
        for f in files
        if str(f.get("name") or "").lower() not in {"challenge.md"}
    ]
    unpacked_summary: list[dict[str, Any]] = []
    handout_map: dict[str, Any] = {}
    if handout_dir and files:
        unpacked_summary = auto_unpack_handout_archives(handout_dir)
        handout_map = build_handout_map(handout_dir, unpacked_summary)
        try:
            (handout_dir / ".handout_map.json").write_text(
                json.dumps(handout_map, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except OSError:
            pass
    sample_flags = extract_sample_flags_from_dir(handout_dir) if handout_dir else []
    challenge_md = _read_challenge_md(handout_dir) if handout_dir else ""
    return {
        "handout_dir": str(handout_dir) if handout_dir and files else None,
        "files": files,
        "has_attachments": bool(non_brief_files),
        "challenge_md": challenge_md,
        "sample_flags": sample_flags,
        "handout_map": handout_map,
        "skipped": skipped,
    }


def stage_challenge_handouts(
    platform: Any | None,
    challenge_id: str,
    state_dir: str | Path,
    *,
    max_files: int = MAX_HANDOUT_FILES,
    max_file_bytes: int = MAX_HANDOUT_FILE_BYTES,
    max_total_bytes: int = MAX_HANDOUT_TOTAL_BYTES,
) -> dict[str, Any]:
    """Fetch and cache official challenge handouts under ``<state_dir>/handouts/``.

    Gracefully returns an empty manifest when ``platform`` is None or does not
    expose ``list_files`` / ``download_file``.
    """
    if (
        platform is None
        or not hasattr(platform, "list_files")
        or not hasattr(platform, "download_file")
    ):
        return _build_manifest_result(handout_dir=None, files=[], skipped=[])

    try:
        entries = list(platform.list_files(challenge_id) or [])
    except Exception as exc:
        logger.warning("handout list_files skipped for %s: %s", challenge_id, exc)
        return _build_manifest_result(handout_dir=None, files=[], skipped=[f"list_error:{type(exc).__name__}"])

    if not entries:
        return _build_manifest_result(handout_dir=None, files=[], skipped=[])

    session_fp = platform_session_key(platform) or getattr(platform, "name", "platform")
    cache_key = sha256_hex(f"{session_fp}|{challenge_id}")[:20]
    handout_dir = (Path(state_dir).expanduser().resolve() / "handouts" / cache_key)
    handout_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    manifest_file = handout_dir / ".manifest.json"

    # Reuse validated cache if every listed file is already staged with matching size.
    if manifest_file.is_file():
        try:
            cached = json.loads(manifest_file.read_text(encoding="utf-8"))
            cached_files = cached.get("files") if isinstance(cached, dict) else None
            if isinstance(cached_files, list) and cached_files:
                all_present = True
                for item in cached_files:
                    rel = safe_relative_handout_path(str(item.get("path") or ""))
                    if rel is None or not (handout_dir / rel).is_file():
                        all_present = False
                        break
                if all_present and len(cached_files) == min(len(entries), max_files):
                    return _build_manifest_result(
                        handout_dir=handout_dir,
                        files=cached_files,
                        skipped=list(cached.get("skipped") or []),
                    )
        except Exception:
            pass

    staged_files: list[dict[str, Any]] = []
    skipped: list[str] = []
    total_bytes = 0
    resolved_root = handout_dir.resolve()

    for entry in entries:
        if len(staged_files) >= max_files:
            skipped.append(f"file_limit_exceeded:{getattr(entry, 'path', '')}")
            continue
        remote_path = str(getattr(entry, "path", "") or "")
        rel = safe_relative_handout_path(remote_path)
        if rel is None:
            skipped.append(f"unsafe_path:{remote_path[:80]}")
            continue
        est_size = int(getattr(entry, "size_bytes", 0) or 0)
        if est_size > max_file_bytes:
            skipped.append(f"too_large:{remote_path}:{est_size}")
            continue
        if total_bytes + est_size > max_total_bytes:
            skipped.append(f"total_cap_exceeded:{remote_path}")
            continue
        dest = (handout_dir / rel).resolve()
        try:
            dest.relative_to(resolved_root)
        except ValueError:
            skipped.append(f"path_escape:{remote_path[:80]}")
            continue
        try:
            size_written, digest = platform.download_file(
                challenge_id,
                remote_path,
                dest,
                max_bytes=min(max_file_bytes, max_total_bytes - total_bytes),
            )
        except Exception as exc:
            skipped.append(f"download_failed:{remote_path}:{type(exc).__name__}")
            continue
        total_bytes += size_written
        staged_files.append(
            {
                "name": str(getattr(entry, "name", "") or rel.name),
                "path": rel.as_posix(),
                "size_bytes": size_written,
                "sha256": digest,
            }
        )

    try:
        manifest_file.write_text(
            json.dumps({"challenge_id": challenge_id, "files": staged_files, "skipped": skipped}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except OSError:
        pass

    return _build_manifest_result(
        handout_dir=handout_dir if staged_files else None,
        files=staged_files,
        skipped=skipped,
    )
