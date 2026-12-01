"""Controlled artifact storage.

Artifacts are the only place raw observations live.  They are written with
generated names, hashes, restrictive permissions and a provenance row.  Reads
reject traversal and symlink escapes and verify the content hash.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Iterable

from ..contracts import ArtifactRef, ObservationSource
from ..errors import ArtifactAccessError, ArtifactIntegrityError
from ..ids import new_id
from ..redaction import decode_preview, redact_text
from ..timeutil import from_iso, to_iso, utc_now
from .db import Database


class FileArtifactStore:
    def __init__(self, db: Database, state_dir: str | Path):
        self.db = db
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.runs_root = self.state_dir / "runs"

    # -- paths ---------------------------------------------------------
    def run_root(self, run_id: str) -> Path:
        if not run_id or "/" in run_id or "\\" in run_id or run_id in {".", ".."}:
            raise ArtifactAccessError(f"invalid run id: {run_id!r}")
        return self.runs_root / run_id

    def artifacts_dir(self, run_id: str) -> Path:
        return self.run_root(run_id) / "artifacts"

    def _path_for(self, run_id: str, artifact_id: str) -> Path:
        if not artifact_id or "/" in artifact_id or "\\" in artifact_id:
            raise ArtifactAccessError("invalid artifact id")
        return self.artifacts_dir(run_id) / artifact_id

    # -- write ---------------------------------------------------------
    def put_chunks(
        self,
        chunks: Iterable[bytes],
        *,
        run_id: str,
        instance_id: str,
        media_type: str,
        source_tool: str,
        source_action_id: str | None,
        observation_source: ObservationSource,
        max_bytes: int,
        parent_artifact_id: str | None = None,
        tainted_values: Iterable[str] = (),
        truncated: bool = False,
    ) -> ArtifactRef:
        artifact_id = new_id("artifact")
        directory = self.artifacts_dir(run_id)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
        path = self._path_for(run_id, artifact_id)

        digest = hashlib.sha256()
        size = 0
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                for chunk in chunks:
                    if not chunk:
                        continue
                    remaining = max_bytes - size
                    if remaining <= 0:
                        truncated = True
                        break
                    if len(chunk) > remaining:
                        piece = chunk[:remaining]
                        handle.write(piece)
                        digest.update(piece)
                        size += len(piece)
                        truncated = True
                        break
                    handle.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        relative_path = str(path.relative_to(self.state_dir))
        collected_at = utc_now()
        ref = ArtifactRef(
            artifact_id=artifact_id,
            run_id=run_id,
            instance_id=instance_id,
            relative_path=relative_path,
            sha256=digest.hexdigest(),
            size_bytes=size,
            media_type=media_type,
            source_tool=source_tool,
            source_action_id=source_action_id,
            observation_source=observation_source,
            collected_at=collected_at,
            raw_complete=not truncated,
            truncated=truncated,
            truncation_reason="max_output_bytes" if truncated else None,
            parent_artifact_id=parent_artifact_id,
        )
        tainted = sorted({str(value) for value in tainted_values if str(value)})
        try:
            with self.db.tx() as conn:
                conn.execute(
                    """
                    INSERT INTO artifacts (
                        artifact_id, run_id, instance_id, relative_path, sha256,
                        size_bytes, media_type, source_tool, source_action_id,
                        observation_source, parent_artifact_id, raw_complete,
                        truncated, truncation_reason, collected_at,
                        tainted_values_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ref.artifact_id,
                        ref.run_id,
                        ref.instance_id,
                        ref.relative_path,
                        ref.sha256,
                        ref.size_bytes,
                        ref.media_type,
                        ref.source_tool,
                        ref.source_action_id,
                        ref.observation_source.value,
                        ref.parent_artifact_id,
                        1 if ref.raw_complete else 0,
                        1 if ref.truncated else 0,
                        ref.truncation_reason,
                        to_iso(ref.collected_at),
                        json.dumps(tainted, ensure_ascii=False),
                    ),
                )
        except BaseException:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return ref

    def put_bytes(self, data: bytes, **kwargs) -> ArtifactRef:
        return self.put_chunks([data], **kwargs)

    # -- read ----------------------------------------------------------
    def get_ref(self, artifact_id: str) -> ArtifactRef:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM artifacts WHERE artifact_id = ?", (artifact_id,)
            ).fetchone()
        if row is None:
            raise ArtifactAccessError(f"unknown artifact: {artifact_id}")
        return self._row_to_ref(row)

    def _row_to_ref(self, row) -> ArtifactRef:
        return ArtifactRef(
            artifact_id=row["artifact_id"],
            run_id=row["run_id"],
            instance_id=row["instance_id"],
            relative_path=row["relative_path"],
            sha256=row["sha256"],
            size_bytes=int(row["size_bytes"]),
            media_type=row["media_type"],
            source_tool=row["source_tool"],
            source_action_id=row["source_action_id"],
            observation_source=ObservationSource(row["observation_source"]),
            collected_at=from_iso(row["collected_at"]) or utc_now(),
            raw_complete=bool(row["raw_complete"]),
            truncated=bool(row["truncated"]),
            truncation_reason=row["truncation_reason"],
            parent_artifact_id=row["parent_artifact_id"],
        )

    def _resolve(self, relative_path: str) -> Path:
        path = (self.state_dir / relative_path).resolve()
        root = self.state_dir.resolve()
        try:
            path.relative_to(root)
        except ValueError as exc:
            raise ArtifactAccessError("artifact path escapes the state directory") from exc
        return path

    def read(
        self,
        artifact_id: str,
        *,
        run_id: str,
        allowed_external_ids: set[str] | None = None,
        offset_bytes: int = 0,
        limit_bytes: int = 65536,
    ) -> bytes:
        ref = self.get_ref(artifact_id)
        allowed = allowed_external_ids or set()
        if ref.run_id != run_id and artifact_id not in allowed:
            raise ArtifactAccessError("artifact belongs to another run and was not carried over")
        path = self._resolve(ref.relative_path)
        if path.is_symlink():
            raise ArtifactAccessError("symbolic-link artifacts are not readable")
        if not path.is_file():
            raise ArtifactAccessError("artifact file is missing")
        if offset_bytes < 0 or limit_bytes < 0:
            raise ArtifactAccessError("invalid byte range")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != ref.sha256:
            raise ArtifactIntegrityError("artifact content hash mismatch")
        return data[offset_bytes : offset_bytes + limit_bytes]

    def read_all(
        self,
        artifact_id: str,
        *,
        run_id: str,
        allowed_external_ids: set[str] | None = None,
    ) -> bytes:
        return self.read(
            artifact_id,
            run_id=run_id,
            allowed_external_ids=allowed_external_ids,
            offset_bytes=0,
            limit_bytes=1 << 30,
        )

    def preview(self, artifact_id: str, *, run_id: str, max_bytes: int = 1024,
                allowed_external_ids: set[str] | None = None) -> str:
        ref = self.get_ref(artifact_id)
        data = self.read(
            artifact_id,
            run_id=run_id,
            allowed_external_ids=allowed_external_ids,
            offset_bytes=0,
            limit_bytes=max_bytes + 1,
        )
        return decode_preview(data, ref.media_type, max_bytes)

    # -- recovery ------------------------------------------------------
    def quarantine_orphans(self, run_id: str) -> int:
        """Move files without a provenance row out of the scannable area."""
        directory = self.artifacts_dir(run_id)
        if not directory.is_dir():
            return 0
        with self.db.tx() as conn:
            known = {
                row[0]
                for row in conn.execute(
                    "SELECT artifact_id FROM artifacts WHERE run_id = ?", (run_id,)
                )
            }
        quarantine = directory / "_orphan"
        moved = 0
        for child in directory.iterdir():
            if child.name.startswith("_orphan") or child.name in known:
                continue
            quarantine.mkdir(mode=0o700, exist_ok=True)
            target = quarantine / child.name
            try:
                shutil.move(str(child), str(target))
                moved += 1
            except OSError:
                continue
        return moved
