"""Independent effect oracle.

The coordinator decides whether a protocol request may mutate state.  This
oracle independently applies only accepted records to canonical file and
directory images and checks that each durable operation has exactly one
effect.  It is intentionally simpler than the coordinator so that a shared
blind spot in validation logic is less likely to hide corruption.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from .models import (
    DirectoryMutationRecord,
    MutationOperation,
    WritebackRecord,
)


@dataclass
class OracleViolation:
    code: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "evidence": self.evidence}


class EffectOracle:
    """Canonical sparse byte images and directory entry maps."""

    def __init__(self) -> None:
        self.files: dict[str, bytearray] = {}
        self.directories: dict[str, dict[str, str]] = {}
        self.applied_writeback_ids: set[str] = set()
        self.applied_mutation_ids: set[str] = set()
        self.effect_log: list[dict[str, Any]] = []
        self.violations: list[OracleViolation] = []

    @staticmethod
    def file_key(fsid: str, fid: str) -> str:
        return f"{fsid}:{fid}"

    @staticmethod
    def directory_key(fsid: str, dir_fid: str) -> str:
        return f"{fsid}:directory:{dir_fid}"

    def file_bytes(self, fsid: str, fid: str) -> bytes:
        return bytes(self.files.get(self.file_key(fsid, fid), bytearray()))

    def file_digest(self, fsid: str, fid: str) -> str:
        return hashlib.sha256(self.file_bytes(fsid, fid)).hexdigest()

    def directory_entries(self, fsid: str, dir_fid: str) -> dict[str, str]:
        return dict(self.directories.get(self.directory_key(fsid, dir_fid), {}))

    def _violation(self, code: str, message: str, evidence: dict[str, Any]) -> None:
        self.violations.append(OracleViolation(code, message, evidence))

    def apply_writeback(self, record: WritebackRecord) -> str | None:
        if not record.accepted:
            return None
        evidence = {
            "writeback_id": record.writeback_id,
            "client_id": record.client_id,
            "fsid": record.fsid,
            "fid": record.fid,
        }
        if record.writeback_id in self.applied_writeback_ids:
            self._violation(
                "DUPLICATE_WRITEBACK_EFFECT",
                "same accepted writeback ID reached the canonical image twice",
                evidence,
            )
            return self.file_digest(record.fsid, record.fid)

        key = self.file_key(record.fsid, record.fid)
        image = self.files.setdefault(key, bytearray())
        for page in record.pages:
            required = page.offset + page.length
            if len(image) < required:
                image.extend(b"\x00" * (required - len(image)))
            image[page.offset : page.offset + page.length] = page.data

        self.applied_writeback_ids.add(record.writeback_id)
        digest = hashlib.sha256(bytes(image)).hexdigest()
        self.effect_log.append(
            {
                "kind": "writeback",
                "id": record.writeback_id,
                "client_id": record.client_id,
                "fsid": record.fsid,
                "fid": record.fid,
                "digest": digest,
                "pages": len(record.pages),
            }
        )
        return digest

    def apply_mutation(self, record: DirectoryMutationRecord) -> None:
        if not record.accepted:
            return
        evidence = {
            "mutation_id": record.mutation_id,
            "client_id": record.client_id,
            "fsid": record.fsid,
            "dir_fid": record.dir_fid,
            "name": record.name,
            "operation": record.operation.value if isinstance(record.operation, MutationOperation) else record.operation,
        }
        if record.mutation_id in self.applied_mutation_ids:
            self._violation(
                "DUPLICATE_DIRECTORY_EFFECT",
                "same directory mutation reached the canonical directory twice",
                evidence,
            )
            return

        key = self.directory_key(record.fsid, record.dir_fid)
        entries = self.directories.setdefault(key, {})
        operation = record.operation.value if isinstance(record.operation, MutationOperation) else str(record.operation)

        if operation in {MutationOperation.CREATE.value, MutationOperation.MKDIR.value}:
            entries[record.name] = record.target_fid or record.name
        elif operation == MutationOperation.UNLINK.value:
            entries.pop(record.name, None)
        elif operation == MutationOperation.RENAME.value:
            target_name = record.target_name or record.name
            target_fid = record.target_fid or entries.get(record.name, target_name)
            entries.pop(record.name, None)
            entries[target_name] = target_fid
        else:
            self._violation(
                "UNKNOWN_DIRECTORY_OPERATION",
                f"unsupported directory operation {operation!r}",
                evidence,
            )
            return

        self.applied_mutation_ids.add(record.mutation_id)
        self.effect_log.append(
            {
                "kind": "directory",
                "id": record.mutation_id,
                "client_id": record.client_id,
                "fsid": record.fsid,
                "dir_fid": record.dir_fid,
                "operation": operation,
                "entries": dict(entries),
            }
        )

    def assert_safe(self) -> list[OracleViolation]:
        return list(self.violations)

    def snapshot(self) -> dict[str, Any]:
        return {
            "files": {
                key: {"size": len(image), "digest": hashlib.sha256(bytes(image)).hexdigest()}
                for key, image in self.files.items()
            },
            "directories": {key: dict(entries) for key, entries in self.directories.items()},
            "applied_writeback_ids": sorted(self.applied_writeback_ids),
            "applied_mutation_ids": sorted(self.applied_mutation_ids),
            "violations": [item.as_dict() for item in self.violations],
        }
