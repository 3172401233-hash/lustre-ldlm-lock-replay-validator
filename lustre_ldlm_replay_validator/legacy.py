"""Deliberately unsafe range-only replay control.

This module is the negative control for the validator.  It reproduces the
reported failure ordering: an evicted client's old replay is accepted, a new
owner gets the same extent, old handles/cache write back after the new owner,
duplicate pages are applied twice, and directory/data locks from different
recovery generations are combined.

It is not used by the safe coordinator.  Tests and acceptance reports run it
to prove that the scenario is executable and that the safe model would have
detected the same symptoms.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import (
    AckWritebackEvent,
    CompleteRecovery,
    ConnectClient,
    Decision,
    DirectoryMutationEvent,
    EvictClient,
    Failover,
    LockEvent,
    LockMode,
    PageWrite,
    Range,
    ReleaseLockEvent,
    Tick,
    WritebackEvent,
)


INCIDENT_FSID = "lustre"
UNAVAILABLE_FSID = "unaffected-fs"
FILE_FID = "fid:0x1001"
DIR_FID = "fid:0x1000"
EXTENT = Range(0, 4096)
OLD_PAYLOAD = b"OLD-CLIENT-CACHED-PAGE-A-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
NEW_PAYLOAD = b"NEW-CLIENT-B-VALID-WRITE-B-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
OTHER_PAYLOAD = b"UNAFFECTED-FILESYSTEM-STILL-SERVING-CCCCCCCCCCCCCCCCCCCCCCCC"


@dataclass
class LegacyIncidentResult:
    unsafe: bool
    violation_codes: list[str]
    violations: list[dict[str, Any]] = field(default_factory=list)
    final_file: bytes = b""
    final_directory: dict[str, str] = field(default_factory=dict)
    range_owner_records: list[dict[str, Any]] = field(default_factory=list)
    writeback_applications: int = 0
    duplicate_writeback_ids: list[str] = field(default_factory=list)
    cross_generation_bundles: int = 0
    unaffected_file: bytes = b""
    recovery_duration_s: float | None = None
    decisions: list[Decision] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "unsafe": self.unsafe,
            "violation_codes": self.violation_codes,
            "violations": self.violations,
            "final_file_digest": __import__("hashlib").sha256(self.final_file).hexdigest(),
            "final_file_prefix": self.final_file[:32].decode("utf-8", "replace"),
            "final_directory": self.final_directory,
            "range_owner_records": self.range_owner_records,
            "writeback_applications": self.writeback_applications,
            "duplicate_writeback_ids": self.duplicate_writeback_ids,
            "cross_generation_bundles": self.cross_generation_bundles,
            "unaffected_file_prefix": self.unaffected_file[:32].decode("utf-8", "replace"),
            "recovery_duration_s": self.recovery_duration_s,
        }


class BuggyLDLMReplay:
    """Range-only, generation-agnostic replay state machine."""

    def __init__(self) -> None:
        self.generations: dict[str, int] = {INCIDENT_FSID: 1, UNAVAILABLE_FSID: 1}
        self.sessions: dict[str, str] = {}
        self.evicted: set[str] = set()
        self.lock_records: dict[str, dict[str, Any]] = {}
        self.owner_records: list[dict[str, Any]] = []
        self.files: dict[str, bytearray] = {}
        self.directories: dict[str, dict[str, str]] = {}
        self.writeback_counts: dict[str, int] = {}
        self.violations: list[dict[str, Any]] = []
        self.recovery_started: dict[str, float] = {}
        self.recovery_duration: float | None = None

    def _violation(self, code: str, at_s: float, message: str, evidence: dict[str, Any]) -> None:
        self.violations.append({"code": code, "at_s": at_s, "message": message, "evidence": evidence})

    @staticmethod
    def _file_key(fsid: str, fid: str) -> str:
        return f"{fsid}:{fid}"

    def _apply_page(self, fsid: str, fid: str, page: PageWrite) -> None:
        key = self._file_key(fsid, fid)
        image = self.files.setdefault(key, bytearray())
        required = page.offset + page.length
        if len(image) < required:
            image.extend(b"\x00" * (required - len(image)))
        image[page.offset : page.offset + page.length] = page.data

    def process(self, events: list[Any]) -> list[Decision]:
        decisions: list[Decision] = []
        for event in events:
            if isinstance(event, Tick):
                continue
            if isinstance(event, Failover):
                current = self.generations[event.fsid]
                self.generations[event.fsid] = event.new_generation or current + 1
                self.recovery_started[event.fsid] = event.at_s
                # The buggy recovery index drops current owners but keeps old
                # handles; delayed replay can therefore resurrect ownership.
                self.owner_records = [
                    record for record in self.owner_records if record["fsid"] != event.fsid
                ]
                decisions.append(Decision(True, "OK", "buggy failover", event.at_s, f"failover:{event.fsid}"))
            elif isinstance(event, EvictClient):
                self.evicted.add(event.client_id)
                decisions.append(Decision(True, "OK", "client marked evicted", event.at_s, f"evict:{event.client_id}"))
            elif isinstance(event, ConnectClient):
                session_id = event.session_id or f"{event.client_id}-session"
                self.sessions[session_id] = event.client_id
                decisions.append(Decision(True, "OK", "connected", event.at_s, f"connect:{session_id}", {"session_id": session_id}))
            elif isinstance(event, LockEvent):
                decisions.append(self._lock(event))
            elif isinstance(event, ReleaseLockEvent):
                self.lock_records.pop(event.lock_handle, None)
                decisions.append(Decision(True, "OK", "released", event.at_s, f"release:{event.lock_handle}"))
            elif isinstance(event, WritebackEvent):
                decisions.append(self._writeback(event))
            elif isinstance(event, AckWritebackEvent):
                continue
            elif isinstance(event, DirectoryMutationEvent):
                decisions.append(self._directory(event))
            elif isinstance(event, CompleteRecovery):
                started = self.recovery_started.get(event.fsid, event.at_s)
                self.recovery_duration = event.at_s - started
                decisions.append(Decision(True, "OK", "recovery complete", event.at_s, f"complete:{event.fsid}"))
            else:
                raise TypeError(f"unsupported event {type(event)!r}")
        return decisions

    def _lock(self, event: LockEvent) -> Decision:
        current_generation = self.generations.get(event.fsid, 1)
        claimed = event.recovery_generation if event.recovery_generation is not None else current_generation
        if event.client_id in self.evicted:
            self._violation(
                "EVICTED_SESSION_AUTHORIZATION",
                event.at_s,
                "evicted client lock replay accepted",
                {"client_id": event.client_id, "request_id": event.request_id},
            )
        if claimed != current_generation:
            self._violation(
                "STALE_GENERATION_REQUEST",
                event.at_s,
                "old recovery generation lock accepted by range-only replay",
                {"claimed": claimed, "current": current_generation, "request_id": event.request_id},
            )

        handle = event.lock_handle or f"buggy-handle-{event.request_id}"
        kind = event.kind.value if hasattr(event.kind, "value") else str(event.kind)
        rng = event.rng
        for record in self.owner_records:
            if (
                record["fsid"] == event.fsid
                and record["fid"] == event.fid
                and record["kind"] == kind
                and record["client_id"] != event.client_id
                and rng is not None
                and rng.overlaps(record["range"])
            ):
                self._violation(
                    "LOCK_OWNER_OVERLAP",
                    event.at_s,
                    "two clients are accepted as owners of the same range",
                    {
                        "new_client": event.client_id,
                        "existing_client": record["client_id"],
                        "existing_handle": record["handle"],
                        "new_handle": handle,
                    },
                )

        # Delayed file-data replay is wrongly assigned to the new generation;
        # the old directory replay below remains tagged with generation one.
        record_generation = claimed
        if event.replay and kind == "file_data" and claimed < current_generation:
            record_generation = current_generation
            handle = f"buggy-handle-{event.request_id}-newgen"

        record = {
            "handle": handle,
            "request_id": event.request_id,
            "client_id": event.client_id,
            "fsid": event.fsid,
            "fid": event.fid,
            "kind": kind,
            "range": rng,
            "generation": record_generation,
            "at_s": event.at_s,
        }
        self.lock_records[handle] = record
        self.owner_records.append(record)
        return Decision(
            True,
            "OK",
            "buggy range-only lock replay granted",
            event.at_s,
            event.request_id,
            {"lock_handle": handle, "recovery_generation": record_generation},
        )

    def _writeback(self, event: WritebackEvent) -> Decision:
        lock = self.lock_records.get(event.lock_handle)
        generation = lock["generation"] if lock else (
            event.recovery_generation or self.generations.get(event.fsid, 1)
        )
        current_generation = self.generations.get(event.fsid, 1)
        if event.client_id in self.evicted:
            self._violation(
                "EVICTED_CLIENT_WRITEBACK",
                event.at_s,
                "old evicted client writeback applied",
                {"writeback_id": event.writeback_id, "lock_handle": event.lock_handle},
            )
        if generation < current_generation:
            self._violation(
                "STALE_WRITEBACK_GENERATION",
                event.at_s,
                "old-generation writeback applied",
                {"writeback_id": event.writeback_id, "generation": generation, "current": current_generation},
            )

        count = self.writeback_counts.get(event.writeback_id, 0) + 1
        self.writeback_counts[event.writeback_id] = count
        if count > 1:
            self._violation(
                "DUPLICATE_WRITEBACK_EFFECT",
                event.at_s,
                "same dirty writeback was replayed and applied more than once",
                {"writeback_id": event.writeback_id, "applications": count},
            )

        for page in event.pages:
            self._apply_page(event.fsid, event.fid, page)

        self._violation(
            "STALE_WRITEBACK_APPLIED",
            event.at_s,
            "writeback reached canonical image without version/owner fencing",
            {
                "writeback_id": event.writeback_id,
                "client_id": event.client_id,
                "lock_handle": event.lock_handle,
                "pages": len(event.pages),
            },
        )
        return Decision(
            True,
            "OK",
            "buggy writeback applied",
            event.at_s,
            event.writeback_id,
            {"applications": count, "generation": generation},
        )

    def _directory(self, event: DirectoryMutationEvent) -> Decision:
        dir_lock = self.lock_records.get(event.directory_lock_handle)
        data_lock = self.lock_records.get(event.data_lock_handle) if event.data_lock_handle else None
        generations = []
        if dir_lock:
            generations.append(dir_lock["generation"])
        if data_lock:
            generations.append(data_lock["generation"])
        if len(set(generations)) > 1:
            self._violation(
                "CROSS_GENERATION_LOCK_BUNDLE",
                event.at_s,
                "directory and file data locks come from different recovery generations",
                {
                    "directory_handle": event.directory_lock_handle,
                    "directory_generation": dir_lock["generation"] if dir_lock else None,
                    "data_handle": event.data_lock_handle,
                    "data_generation": data_lock["generation"] if data_lock else None,
                },
            )

        key = f"{event.fsid}:directory:{event.dir_fid}"
        entries = self.directories.setdefault(key, {})
        operation = event.operation.value if hasattr(event.operation, "value") else str(event.operation)
        if operation in {"create", "mkdir"}:
            entries[event.name] = event.target_fid or event.name
        elif operation == "unlink":
            entries.pop(event.name, None)
        elif operation == "rename":
            target_name = event.target_name or event.name
            entries.pop(event.name, None)
            entries[target_name] = event.target_fid or target_name

        self._violation(
            "DIRECTORY_MUTATION_APPLIED_WITHOUT_BARRIER",
            event.at_s,
            "directory state changed using an insufficiently validated lock bundle",
            {"mutation_id": event.mutation_id, "name": event.name, "operation": operation},
        )
        return Decision(True, "OK", "buggy directory mutation applied", event.at_s, event.mutation_id)


def build_legacy_incident_events() -> list[Any]:
    """Build the exact dangerous ordering described in the task."""
    return [
        ConnectClient(client_id="client-a", at_s=1.0, fsid=INCIDENT_FSID, session_id="sess-a-old"),
        LockEvent(
            request_id="req-a-data-lock-1", client_id="client-a", at_s=2.0,
            fsid=INCIDENT_FSID, fid=FILE_FID, kind="file_data",
            rng=EXTENT, mode=LockMode.EXCLUSIVE, session_id="sess-a-old",
            recovery_generation=1, inode_version=9,
        ),
        LockEvent(
            request_id="req-a-dir-lock-1", client_id="client-a", at_s=2.2,
            fsid=INCIDENT_FSID, fid=DIR_FID, kind="directory",
            mode=LockMode.EXCLUSIVE, session_id="sess-a-old",
            recovery_generation=1, directory_version=4,
        ),
        WritebackEvent(
            writeback_id="wb-a-before-failover", client_id="client-a", at_s=3.0,
            fsid=INCIDENT_FSID, fid=FILE_FID,
            pages=[PageWrite("page-a-0", 0, OLD_PAYLOAD, dirty_version=1)],
            session_id="sess-a-old", lock_handle="buggy-handle-req-a-data-lock-1",
            recovery_generation=1, expected_inode_version=9,
        ),
        Failover(at_s=100.0, fsid=INCIDENT_FSID, new_generation=2),
        # An unaffected filesystem continues normal I/O during the recovery.
        ConnectClient(client_id="client-c", at_s=100.05, fsid=UNAVAILABLE_FSID, session_id="sess-c-other"),
        LockEvent(
            request_id="req-c-other-lock", client_id="client-c", at_s=100.1,
            fsid=UNAVAILABLE_FSID, fid="fid:other", kind="file_data", rng=Range(0, 256),
            session_id="sess-c-other", recovery_generation=1, inode_version=1,
        ),
        WritebackEvent(
            writeback_id="wb-c-other", client_id="client-c", at_s=100.15,
            fsid=UNAVAILABLE_FSID, fid="fid:other",
            pages=[PageWrite("page-c-0", 0, OTHER_PAYLOAD, dirty_version=1)],
            session_id="sess-c-other", lock_handle="buggy-handle-req-c-other-lock",
            recovery_generation=1, expected_inode_version=1,
        ),
        ReleaseLockEvent(
            lock_handle="buggy-handle-req-c-other-lock", client_id="client-c",
            at_s=100.2, fsid=UNAVAILABLE_FSID, session_id="sess-c-other",
        ),
        EvictClient(client_id="client-a", at_s=100.25, fsid=INCIDENT_FSID, session_id="sess-a-old"),
        ConnectClient(client_id="client-b", at_s=101.0, fsid=INCIDENT_FSID, session_id="sess-b-new"),
        LockEvent(
            request_id="req-b-data-lock", client_id="client-b", at_s=101.1,
            fsid=INCIDENT_FSID, fid=FILE_FID, kind="file_data", rng=EXTENT,
            session_id="sess-b-new", recovery_generation=2, inode_version=10,
        ),
        LockEvent(
            request_id="req-b-dir-lock", client_id="client-b", at_s=101.2,
            fsid=INCIDENT_FSID, fid=DIR_FID, kind="directory",
            session_id="sess-b-new", recovery_generation=2, directory_version=5,
        ),
        DirectoryMutationEvent(
            mutation_id="dir-b-publish", client_id="client-b", at_s=102.0,
            fsid=INCIDENT_FSID, dir_fid=DIR_FID, name="report.txt", operation="create",
            session_id="sess-b-new",
            directory_lock_handle="buggy-handle-req-b-dir-lock",
            data_lock_handle="buggy-handle-req-b-data-lock",
            recovery_generation=2, expected_dir_version=5, expected_inode_version=10,
            target_fid=FILE_FID,
        ),
        WritebackEvent(
            writeback_id="wb-b-new-owner", client_id="client-b", at_s=102.2,
            fsid=INCIDENT_FSID, fid=FILE_FID,
            pages=[PageWrite("page-b-0", 0, NEW_PAYLOAD, dirty_version=1)],
            session_id="sess-b-new", lock_handle="buggy-handle-req-b-data-lock",
            recovery_generation=2, expected_inode_version=10,
        ),
        # The evicted A lock replay is incorrectly restored on the new primary.
        LockEvent(
            request_id="req-a-data-replay", client_id="client-a", at_s=102.5,
            fsid=INCIDENT_FSID, fid=FILE_FID, kind="file_data", rng=EXTENT,
            session_id="sess-a-old", lock_handle="buggy-handle-req-a-data-lock-1",
            recovery_generation=1, inode_version=9, replay=True,
        ),
        # The directory lock replay is processed by the old generation path.
        LockEvent(
            request_id="req-a-dir-replay", client_id="client-a", at_s=102.6,
            fsid=INCIDENT_FSID, fid=DIR_FID, kind="directory",
            session_id="sess-a-old", lock_handle="buggy-handle-req-a-dir-lock-1",
            recovery_generation=1, directory_version=4, replay=True,
        ),
        # Same unfinished dirty page is replayed twice with the same ID.
        WritebackEvent(
            writeback_id="wb-a-stale-replay", client_id="client-a", at_s=103.0,
            fsid=INCIDENT_FSID, fid=FILE_FID,
            pages=[PageWrite("page-a-0", 0, OLD_PAYLOAD, dirty_version=2)],
            session_id="sess-a-old", lock_handle="buggy-handle-req-a-data-lock-1",
            recovery_generation=1, expected_inode_version=9, replay=True,
        ),
        WritebackEvent(
            writeback_id="wb-a-stale-replay", client_id="client-a", at_s=103.2,
            fsid=INCIDENT_FSID, fid=FILE_FID,
            pages=[PageWrite("page-a-0", 0, OLD_PAYLOAD, dirty_version=2)],
            session_id="sess-a-old", lock_handle="buggy-handle-req-a-data-lock-1",
            recovery_generation=1, expected_inode_version=9, replay=True,
        ),
        DirectoryMutationEvent(
            mutation_id="dir-a-old-overwrite", client_id="client-a", at_s=103.5,
            fsid=INCIDENT_FSID, dir_fid=DIR_FID, name="report.txt", operation="create",
            session_id="sess-a-old",
            directory_lock_handle="buggy-handle-req-a-dir-lock-1",
            data_lock_handle="buggy-handle-req-a-data-replay-newgen",
            recovery_generation=1, expected_dir_version=4,
            target_fid="fid:old-a",
        ),
        CompleteRecovery(at_s=104.0, fsid=INCIDENT_FSID),
    ]


def run_legacy_incident(events: list[Any] | None = None) -> LegacyIncidentResult:
    script = events if events is not None else build_legacy_incident_events()
    coordinator = BuggyLDLMReplay()
    decisions = coordinator.process(script)
    final_file = bytes(coordinator.files.get(coordinator._file_key(INCIDENT_FSID, FILE_FID), b""))
    unaffected = bytes(coordinator.files.get(coordinator._file_key(UNAVAILABLE_FSID, "fid:other"), b""))
    directory = dict(coordinator.directories.get(f"{INCIDENT_FSID}:directory:{DIR_FID}", {}))
    codes = sorted({item["code"] for item in coordinator.violations})
    duplicate_ids = [
        writeback_id for writeback_id, count in coordinator.writeback_counts.items() if count > 1
    ]
    cross_bundles = sum(1 for item in coordinator.violations if item["code"] == "CROSS_GENERATION_LOCK_BUNDLE")
    unsafe = (
        b"OLD-CLIENT" in final_file
        and b"NEW-CLIENT-B" not in final_file[: len(NEW_PAYLOAD)]
        and "LOCK_OWNER_OVERLAP" in codes
        and "DUPLICATE_WRITEBACK_EFFECT" in codes
        and "CROSS_GENERATION_LOCK_BUNDLE" in codes
    )
    return LegacyIncidentResult(
        unsafe=unsafe,
        violation_codes=codes,
        violations=coordinator.violations,
        final_file=final_file,
        final_directory=directory,
        range_owner_records=[
            {
                "handle": record["handle"],
                "client_id": record["client_id"],
                "fid": record["fid"],
                "kind": record["kind"],
                "generation": record["generation"],
            }
            for record in coordinator.owner_records
        ],
        writeback_applications=sum(coordinator.writeback_counts.values()),
        duplicate_writeback_ids=duplicate_ids,
        cross_generation_bundles=cross_bundles,
        unaffected_file=unaffected,
        recovery_duration_s=coordinator.recovery_duration,
        decisions=decisions,
    )
