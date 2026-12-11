"""Fail-closed Lustre LDLM replay and writeback coordinator.

The coordinator is a deterministic offline model.  It does not send RPCs or
access a real Lustre filesystem.  Every authorization decision is bound to a
recovery generation, session incarnation, server-issued lock handle, resource
range/fingerprint, inode/directory version, and idempotent writeback identity.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .bounded import BoundedRegistry
from .errors import InvalidEvent, LimitExceeded, RejectionCode, ViolationCode
from .models import (
    AckWritebackEvent,
    ClientSession,
    CompleteRecovery,
    ConnectClient,
    Decision,
    DirectoryMutationEvent,
    DirectoryMutationRecord,
    EvictClient,
    Failover,
    LockEvent,
    LockMode,
    LockRecord,
    LockStatus,
    MutationOperation,
    PageState,
    PageWrite,
    DirtyPage,
    Range,
    RecoveryPhase,
    ResourceKind,
    ResourceLimits,
    RevalidateClient,
    ReleaseLockEvent,
    SessionState,
    Tick,
    Usage,
    Violation,
    WritebackEvent,
    WritebackRecord,
    estimate_record,
)
from .oracle import EffectOracle


@dataclass
class DomainState:
    fsid: str
    generation: int = 1
    phase: RecoveryPhase = RecoveryPhase.ACTIVE
    recovery_count: int = 0
    recovery_started_at: float | None = None
    recovery_completed_at: float | None = None
    recovery_duration_s: float | None = None
    inode_versions: dict[str, int] = field(default_factory=dict)
    directory_versions: dict[str, int] = field(default_factory=dict)


class LustreReplayValidator:
    """Process offline Lustre recovery events and expose audit state."""

    def __init__(self, limits: ResourceLimits | None = None) -> None:
        self.limits = (limits or ResourceLimits()).validate()
        self.domains = BoundedRegistry[str, DomainState](
            self.limits.max_filesystems,
            max_bytes=4 * 1024 * 1024,
            record_overhead=256,
        )
        self.sessions = BoundedRegistry[str, ClientSession](
            self.limits.max_sessions,
            max_bytes=self.limits.max_session_bytes,
        )
        self.locks = BoundedRegistry[str, LockRecord](
            self.limits.max_locks,
            max_bytes=self.limits.max_lock_bytes,
        )
        self.replay_requests = BoundedRegistry[str, Decision](
            self.limits.max_replay_requests,
            max_bytes=self.limits.max_replay_bytes,
        )
        self.writebacks = BoundedRegistry[str, WritebackRecord](
            self.limits.max_writebacks,
            max_bytes=self.limits.max_writeback_bytes,
        )
        self.dirty_pages = BoundedRegistry[str, Any](
            self.limits.max_dirty_pages,
            max_bytes=self.limits.max_dirty_page_bytes,
        )
        self.mutations = BoundedRegistry[str, DirectoryMutationRecord](
            self.limits.max_directory_mutations,
            max_bytes=self.limits.max_mutation_bytes,
        )
        self.oracle = EffectOracle()
        self.decisions: list[Decision] = []
        self.violations: list[Violation] = []
        self.violation_counts: dict[str, int] = defaultdict(int)
        self.now_s = 0.0
        self.processed_events = 0
        self.lock_sequence = 0
        self.session_sequence = 0
        self.quarantined_page_events = 0

    # ------------------------------------------------------------------
    # Common helpers
    # ------------------------------------------------------------------

    def _check_time(self, at_s: float) -> None:
        if not isinstance(at_s, (int, float)) or at_s < 0:
            raise InvalidEvent(f"event time must be a non-negative number, got {at_s!r}")
        if at_s + 1e-9 < self.now_s:
            raise InvalidEvent(
                f"logical time went backwards: now={self.now_s} event={at_s}"
            )
        self.now_s = max(self.now_s, float(at_s))

    def _domain(self, fsid: str, *, create: bool = True) -> DomainState | None:
        domain = self.domains.get(fsid)
        if domain is not None:
            return domain
        if not create:
            return None
        domain = DomainState(fsid=fsid)
        self.domains.add(fsid, domain, size_bytes=estimate_record(domain))
        return domain

    def add_violation(
        self,
        code: str,
        at_s: float,
        message: str,
        evidence: dict[str, Any] | None = None,
        *,
        blocked: bool = True,
        severity: str = "critical",
    ) -> Violation:
        violation = Violation(
            code=code,
            at_s=float(at_s),
            message=message,
            evidence=dict(evidence or {}),
            blocked=blocked,
            severity=severity,
        )
        self.violations.append(violation)
        self.violation_counts[code] += 1
        if len(self.violations) > self.limits.max_violation_samples:
            self.violations.pop(0)
        return violation

    def _record(self, decision: Decision) -> Decision:
        self.decisions.append(decision)
        return decision

    def _reject(
        self,
        code: str,
        reason: str,
        at_s: float,
        request_id: str = "",
        *,
        violation_code: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> Decision:
        codes: list[str] = []
        if violation_code is not None:
            self.add_violation(violation_code, at_s, reason, evidence or {})
            codes.append(violation_code)
        return self._record(
            Decision(
                accepted=False,
                code=code,
                reason=reason,
                at_s=float(at_s),
                request_id=request_id,
                violation_codes=codes,
            )
        )

    def _resolve_session(
        self,
        *,
        client_id: str,
        fsid: str,
        session_id: str | None,
        at_s: float,
        request_id: str,
    ) -> tuple[ClientSession | None, Decision | None]:
        if session_id is not None:
            session = self.sessions.get(session_id)
            if session is None:
                return None, self._reject(
                    RejectionCode.UNKNOWN_SESSION,
                    f"session {session_id!r} is not known on this primary",
                    at_s,
                    request_id,
                    violation_code=ViolationCode.OLD_CACHE_REUSE,
                    evidence={"client_id": client_id, "session_id": session_id, "fsid": fsid},
                )
            if session.client_id != client_id or session.fsid != fsid:
                return None, self._reject(
                    RejectionCode.LOCK_OWNER_MISMATCH,
                    "session identity does not match request client or filesystem",
                    at_s,
                    request_id,
                    violation_code=ViolationCode.EVICTED_SESSION_AUTHORIZATION,
                    evidence={
                        "request_client": client_id,
                        "session_client": session.client_id,
                        "request_fsid": fsid,
                        "session_fsid": session.fsid,
                    },
                )
            return session, None

        matches = [
            session
            for session in self.sessions.values()
            if session.client_id == client_id and session.fsid == fsid
        ]
        if not matches:
            return None, self._reject(
                RejectionCode.UNKNOWN_SESSION,
                f"client {client_id!r} has no registered session",
                at_s,
                request_id,
                violation_code=ViolationCode.OLD_CACHE_REUSE,
                evidence={"client_id": client_id, "fsid": fsid},
            )
        return max(matches, key=lambda item: item.session_epoch), None

    @staticmethod
    def _mode_conflicts(left: LockMode, right: LockMode) -> bool:
        if left == LockMode.SHARED and right == LockMode.SHARED:
            return False
        return True

    # ------------------------------------------------------------------
    # Recovery and session lifecycle
    # ------------------------------------------------------------------

    def tick(self, at_s: float) -> None:
        self._check_time(at_s)

    def failover(self, event: Failover) -> Decision:
        self._check_time(event.at_s)
        domain = self._domain(event.fsid)
        assert domain is not None
        new_generation = event.new_generation if event.new_generation is not None else domain.generation + 1
        if new_generation <= domain.generation:
            raise InvalidEvent(
                f"recovery generation must increase: current={domain.generation} new={new_generation}"
            )

        old_generation = domain.generation
        domain.generation = new_generation
        domain.phase = RecoveryPhase.RECOVERING
        domain.recovery_count += 1
        domain.recovery_started_at = event.at_s
        domain.recovery_completed_at = None
        domain.recovery_duration_s = None

        retired_locks = 0
        for lock in self.locks.values():
            if lock.fsid == event.fsid and lock.status == LockStatus.ACTIVE:
                lock.status = LockStatus.RETIRED
                retired_locks += 1

        recovering_sessions = 0
        for session in self.sessions.values():
            if session.fsid == event.fsid and session.state == SessionState.ACTIVE:
                session.state = SessionState.RECOVERING
                recovering_sessions += 1

        # The recovered primary reports changed inode/directory version numbers.
        for fid, version in list(domain.inode_versions.items()):
            domain.inode_versions[fid] = version + 1
        for dir_fid, version in list(domain.directory_versions.items()):
            domain.directory_versions[dir_fid] = version + 1

        decision = Decision(
            accepted=True,
            code=RejectionCode.OK,
            reason="new primary recovery generation started; old handles are retired",
            at_s=event.at_s,
            request_id=f"failover:{event.fsid}:{new_generation}",
            data={
                "fsid": event.fsid,
                "old_generation": old_generation,
                "generation": new_generation,
                "retired_locks": retired_locks,
                "recovering_sessions": recovering_sessions,
                "durable": event.durable,
                "deadline_s": self.limits.recovery_deadline_s,
            },
        )
        return self._record(decision)

    def evict_client(self, event: EvictClient) -> Decision:
        self._check_time(event.at_s)
        evicted: list[str] = []
        for session_id, session in self.sessions.items():
            if session.client_id != event.client_id or session.fsid != event.fsid:
                continue
            if event.session_id is not None and session_id != event.session_id:
                continue
            session.state = SessionState.EVICTED
            session.last_event_at_s = event.at_s
            evicted.append(session_id)
        return self._record(
            Decision(
                accepted=bool(evicted),
                code=RejectionCode.OK if evicted else RejectionCode.UNKNOWN_SESSION,
                reason="client session evicted; its old cache and handles are fenced",
                at_s=event.at_s,
                request_id=f"evict:{event.client_id}:{event.fsid}",
                data={"client_id": event.client_id, "evicted_sessions": evicted},
            )
        )

    def connect_client(self, event: ConnectClient) -> Decision:
        self._check_time(event.at_s)
        domain = self._domain(event.fsid)
        assert domain is not None
        self.session_sequence += 1
        session_id = event.session_id or f"{event.client_id}:session:{self.session_sequence}"
        existing = self.sessions.get(session_id)
        epoch = event.session_epoch or (existing.session_epoch + 1 if existing else 1)
        if event.recovery_generation is not None and event.recovery_generation != domain.generation:
            return self._reject(
                RejectionCode.STALE_RECOVERY_GENERATION,
                "client connected with a recovery generation older than the new primary",
                event.at_s,
                f"connect:{session_id}",
                violation_code=ViolationCode.STALE_GENERATION_REQUEST,
                evidence={
                    "client_id": event.client_id,
                    "requested_generation": event.recovery_generation,
                    "current_generation": domain.generation,
                },
            )
        session = ClientSession(
            session_id=session_id,
            client_id=event.client_id,
            fsid=event.fsid,
            session_epoch=epoch,
            state=SessionState.ACTIVE,
            recovery_generation=domain.generation,
            created_at_s=event.at_s,
            last_event_at_s=event.at_s,
            cache_generation=domain.generation,
        )
        try:
            self.sessions.put(session_id, session, size_bytes=session.estimated_size())
        except LimitExceeded as exc:
            self.add_violation(
                ViolationCode.RESOURCE_LIMIT,
                event.at_s,
                str(exc),
                {"component": "sessions", "limit": self.limits.max_sessions},
            )
            return self._reject(
                RejectionCode.RESOURCE_LIMIT,
                "session registry is at its hard memory/entry limit",
                event.at_s,
                f"connect:{session_id}",
                violation_code=ViolationCode.RESOURCE_LIMIT,
            )
        return self._record(
            Decision(
                accepted=True,
                code=RejectionCode.OK,
                reason="client connected to current recovery generation",
                at_s=event.at_s,
                request_id=f"connect:{session_id}",
                data={
                    "session_id": session_id,
                    "session_epoch": epoch,
                    "recovery_generation": domain.generation,
                },
            )
        )

    def revalidate_client(self, event: RevalidateClient) -> Decision:
        self._check_time(event.at_s)
        domain = self._domain(event.fsid)
        assert domain is not None
        old_epochs = [
            session.session_epoch
            for session in self.sessions.values()
            if session.client_id == event.client_id and session.fsid == event.fsid
        ]
        self.session_sequence += 1
        session_id = event.session_id or f"{event.client_id}:revalidated:{self.session_sequence}"
        epoch = event.session_epoch or (max(old_epochs, default=0) + 1)
        session = ClientSession(
            session_id=session_id,
            client_id=event.client_id,
            fsid=event.fsid,
            session_epoch=epoch,
            state=SessionState.ACTIVE,
            recovery_generation=domain.generation,
            created_at_s=event.at_s,
            last_event_at_s=event.at_s,
            cache_generation=domain.generation,
            revalidated_at_s=event.at_s,
        )
        try:
            self.sessions.add(session_id, session, size_bytes=session.estimated_size())
        except LimitExceeded:
            return self._reject(
                RejectionCode.RESOURCE_LIMIT,
                "cannot create revalidated session under session cap",
                event.at_s,
                f"revalidate:{session_id}",
                violation_code=ViolationCode.RESOURCE_LIMIT,
            )
        for old_session in self.sessions.values():
            if (
                old_session.client_id == event.client_id
                and old_session.fsid == event.fsid
                and old_session.session_id != session_id
                and old_session.state != SessionState.EVICTED
            ):
                old_session.state = SessionState.REVALIDATING

        versions = {
            "inode_versions": dict(domain.inode_versions),
            "directory_versions": dict(domain.directory_versions),
            "recovery_generation": domain.generation,
            "cache_must_invalidate": True,
        }
        return self._record(
            Decision(
                accepted=True,
                code=RejectionCode.OK,
                reason="client revalidated metadata; old cached pages and handles are not reusable",
                at_s=event.at_s,
                request_id=f"revalidate:{session_id}",
                data={"session_id": session_id, "session_epoch": epoch, **versions},
            )
        )

    def complete_recovery(self, event: CompleteRecovery) -> Decision:
        self._check_time(event.at_s)
        domain = self._domain(event.fsid)
        assert domain is not None
        if domain.phase not in {RecoveryPhase.RECOVERING, RecoveryPhase.COMPLETE}:
            return self._reject(
                RejectionCode.RECOVERY_FAILED_CLOSED,
                f"domain {event.fsid} is in phase {domain.phase.value}",
                event.at_s,
                f"complete:{event.fsid}",
            )
        started = domain.recovery_started_at if domain.recovery_started_at is not None else event.at_s
        duration = max(0.0, event.at_s - started)
        domain.recovery_duration_s = duration
        domain.recovery_completed_at = event.at_s
        deadline_ok = duration <= self.limits.recovery_deadline_s + 1e-9
        if not deadline_ok:
            domain.phase = RecoveryPhase.FAILED
            self.add_violation(
                ViolationCode.RECOVERY_DEADLINE,
                event.at_s,
                f"recovery took {duration:.3f}s, limit {self.limits.recovery_deadline_s:.3f}s",
                {"duration_s": duration, "limit_s": self.limits.recovery_deadline_s},
                blocked=False,
                severity="performance",
            )
            return self._record(
                Decision(
                    accepted=False,
                    code=RejectionCode.RECOVERY_DEADLINE_EXCEEDED,
                    reason="recovery exceeded the five-second SLO",
                    at_s=event.at_s,
                    request_id=f"complete:{event.fsid}",
                    data={"duration_s": duration, "deadline_s": self.limits.recovery_deadline_s},
                    violation_codes=[ViolationCode.RECOVERY_DEADLINE],
                )
            )
        domain.phase = RecoveryPhase.COMPLETE
        return self._record(
            Decision(
                accepted=True,
                code=RejectionCode.OK,
                reason="recovery barrier complete; generation-fenced state is consistent",
                at_s=event.at_s,
                request_id=f"complete:{event.fsid}",
                data={
                    "duration_s": duration,
                    "deadline_s": self.limits.recovery_deadline_s,
                    "generation": domain.generation,
                },
            )
        )

    # ------------------------------------------------------------------
    # Lock replay and ownership
    # ------------------------------------------------------------------

    def _normalize_lock_input(self, event: LockEvent) -> tuple[ResourceKind, LockMode, Range | None]:
        kind = event.kind if isinstance(event.kind, ResourceKind) else ResourceKind(event.kind)
        mode = event.mode if isinstance(event.mode, LockMode) else LockMode(event.mode)
        rng = event.rng
        if kind == ResourceKind.FILE_DATA and rng is None:
            rng = Range(0, 1 << 64)
        return kind, mode, rng

    def acquire_lock(self, event: LockEvent) -> Decision:
        self._check_time(event.at_s)
        request_id = event.request_id or f"lock-request:{self.lock_sequence + 1}"
        if not event.client_id or not event.fid:
            return self._reject(
                RejectionCode.INVALID_INPUT,
                "lock request requires client_id and fid",
                event.at_s,
                request_id,
            )
        try:
            kind, mode, rng = self._normalize_lock_input(event)
        except ValueError as exc:
            return self._reject(RejectionCode.INVALID_INPUT, str(exc), event.at_s, request_id)

        domain = self._domain(event.fsid)
        assert domain is not None
        if domain.phase == RecoveryPhase.FAILED:
            return self._reject(
                RejectionCode.RECOVERY_FAILED_CLOSED,
                "filesystem recovery failed closed",
                event.at_s,
                request_id,
            )

        prior = self.replay_requests.get(request_id)
        if isinstance(prior, Decision):
            duplicate = Decision(
                accepted=prior.accepted,
                code=prior.code,
                reason=f"duplicate lock request {request_id}: {prior.reason}",
                at_s=event.at_s,
                request_id=request_id,
                data=dict(prior.data),
                violation_codes=list(prior.violation_codes),
                duplicate=True,
            )
            return self._record(duplicate)

        session, error = self._resolve_session(
            client_id=event.client_id,
            fsid=event.fsid,
            session_id=event.session_id,
            at_s=event.at_s,
            request_id=request_id,
        )
        if error is not None or session is None:
            return error

        if session.state == SessionState.EVICTED:
            return self._reject(
                RejectionCode.SESSION_EVICTED,
                "evicted client cannot recover or acquire locks on the new primary",
                event.at_s,
                request_id,
                violation_code=ViolationCode.EVICTED_SESSION_AUTHORIZATION,
                evidence={
                    "client_id": event.client_id,
                    "session_id": session.session_id,
                    "session_generation": session.recovery_generation,
                    "current_generation": domain.generation,
                    "old_lock_handle": event.lock_handle,
                },
            )

        claimed_generation = (
            event.recovery_generation
            if event.recovery_generation is not None
            else domain.generation
        )
        if claimed_generation != domain.generation:
            return self._reject(
                RejectionCode.STALE_RECOVERY_GENERATION,
                f"lock replay uses generation {claimed_generation}, current is {domain.generation}",
                event.at_s,
                request_id,
                violation_code=ViolationCode.STALE_GENERATION_REQUEST,
                evidence={
                    "client_id": event.client_id,
                    "lock_handle": event.lock_handle,
                    "claimed_generation": claimed_generation,
                    "current_generation": domain.generation,
                    "replay": event.replay,
                },
            )
        if not session.is_authorized(domain.generation):
            return self._reject(
                RejectionCode.SESSION_NOT_REVALIDATED,
                "client session must reconnect and revalidate before lock replay",
                event.at_s,
                request_id,
                violation_code=ViolationCode.OLD_CACHE_REUSE,
                evidence={
                    "client_id": event.client_id,
                    "session_id": session.session_id,
                    "session_state": session.state.value,
                    "session_generation": session.recovery_generation,
                    "current_generation": domain.generation,
                    "old_lock_handle": event.lock_handle,
                },
            )

        old_record: LockRecord | None = None
        if event.lock_handle:
            old_record = self.locks.get(event.lock_handle)
            if old_record is None:
                return self._reject(
                    RejectionCode.UNKNOWN_LOCK_HANDLE,
                    f"old lock handle {event.lock_handle!r} is unknown after recovery",
                    event.at_s,
                    request_id,
                    violation_code=ViolationCode.STALE_LOCK_HANDLE_USE,
                    evidence={"lock_handle": event.lock_handle, "request_id": request_id},
                )
            if (
                old_record.client_id != event.client_id
                or old_record.fsid != event.fsid
                or old_record.fid != event.fid
                or old_record.kind != kind
                or old_record.mode != mode
                or not old_record.rng == rng
            ):
                return self._reject(
                    RejectionCode.LOCK_FINGERPRINT_MISMATCH,
                    "replayed lock fingerprint does not match the durable lock record",
                    event.at_s,
                    request_id,
                    violation_code=ViolationCode.STALE_LOCK_HANDLE_USE,
                    evidence={
                        "request": [event.fsid, kind.value, event.fid, rng.as_dict() if rng else None, mode.value],
                        "record": old_record.fingerprint()[:5],
                        "old_handle": event.lock_handle,
                    },
                )
            if old_record.status != LockStatus.RETIRED or old_record.recovery_generation == domain.generation:
                if old_record.status == LockStatus.ACTIVE and old_record.recovery_generation == domain.generation:
                    return self._record(
                        Decision(
                            accepted=True,
                            code=RejectionCode.OK,
                            reason="current lock handle is already active for this session",
                            at_s=event.at_s,
                            request_id=request_id,
                            data={"lock_handle": old_record.lock_handle, "idempotent": True},
                        )
                    )
                return self._reject(
                    RejectionCode.STALE_LOCK_HANDLE,
                    f"old lock handle has status {old_record.status.value}",
                    event.at_s,
                    request_id,
                    violation_code=ViolationCode.STALE_LOCK_HANDLE_USE,
                    evidence={"lock_handle": event.lock_handle, "status": old_record.status.value},
                )

            if kind == ResourceKind.FILE_DATA and event.inode_version is not None:
                current_version = domain.inode_versions.get(event.fid)
                if current_version is not None and event.inode_version != current_version:
                    return self._reject(
                        RejectionCode.INODE_VERSION_MISMATCH,
                        "replayed data lock references a stale inode version; revalidate metadata",
                        event.at_s,
                        request_id,
                        violation_code=ViolationCode.INODE_VERSION_DIVERGENCE,
                        evidence={
                            "fid": event.fid,
                            "requested_version": event.inode_version,
                            "current_version": current_version,
                            "old_handle": event.lock_handle,
                        },
                    )
            if kind == ResourceKind.DIRECTORY and event.directory_version is not None:
                current_dir_version = domain.directory_versions.get(event.fid)
                if current_dir_version is not None and event.directory_version != current_dir_version:
                    return self._reject(
                        RejectionCode.DIRECTORY_VERSION_MISMATCH,
                        "replayed directory lock references a stale directory version",
                        event.at_s,
                        request_id,
                        violation_code=ViolationCode.DIRECTORY_VERSION_DIVERGENCE,
                        evidence={
                            "dir_fid": event.fid,
                            "requested_version": event.directory_version,
                            "current_version": current_dir_version,
                        },
                    )

        conflicting: list[LockRecord] = []
        for existing in self.locks.values():
            if existing.resource_key != (event.fsid, kind.value, event.fid):
                continue
            if not existing.is_current_active(domain.generation):
                continue
            if existing.client_id == event.client_id and existing.session_id == session.session_id:
                continue
            if self._mode_conflicts(mode, existing.mode) and rng.overlaps(existing.rng):
                conflicting.append(existing)

        if conflicting:
            owners = [
                {"handle": item.lock_handle, "client_id": item.client_id, "session_id": item.session_id}
                for item in conflicting
            ]
            return self._reject(
                RejectionCode.LOCK_RANGE_CONFLICT,
                "same file range already has a valid exclusive owner in this generation",
                event.at_s,
                request_id,
                violation_code=ViolationCode.LOCK_OWNER_OVERLAP,
                evidence={
                    "fsid": event.fsid,
                    "fid": event.fid,
                    "range": rng.as_dict() if rng else None,
                    "new_client": event.client_id,
                    "conflicting_owners": owners,
                },
            )

        self.lock_sequence += 1
        new_handle = f"ldlm-lock:{event.fsid}:g{domain.generation}:{self.lock_sequence:08d}"
        lock = LockRecord(
            lock_handle=new_handle,
            request_id=request_id,
            client_id=event.client_id,
            session_id=session.session_id,
            fsid=event.fsid,
            fid=event.fid,
            kind=kind,
            recovery_generation=domain.generation,
            mode=mode,
            rng=rng,
            inode_version=event.inode_version or domain.inode_versions.get(event.fid),
            directory_version=event.directory_version or domain.directory_versions.get(event.fid),
            status=LockStatus.ACTIVE,
            granted_at_s=event.at_s,
            old_lock_handle=event.lock_handle,
        )
        try:
            self.locks.add(new_handle, lock, size_bytes=lock.estimated_size())
        except LimitExceeded as exc:
            self.locks.discard(new_handle)
            self.add_violation(
                ViolationCode.RESOURCE_LIMIT,
                event.at_s,
                str(exc),
                {"component": "locks_or_replay", "request_id": request_id},
            )
            return self._reject(
                RejectionCode.RESOURCE_LIMIT,
                "lock/replay registry hard limit reached; request fails closed",
                event.at_s,
                request_id,
                violation_code=ViolationCode.RESOURCE_LIMIT,
            )

        if kind == ResourceKind.FILE_DATA and event.inode_version is not None:
            domain.inode_versions.setdefault(event.fid, event.inode_version)
        if kind == ResourceKind.DIRECTORY and event.directory_version is not None:
            domain.directory_versions.setdefault(event.fid, event.directory_version)
        session.last_event_at_s = event.at_s

        decision = Decision(
            accepted=True,
            code=RejectionCode.OK,
            reason="lock granted; new handle is bound to the current recovery generation",
            at_s=event.at_s,
            request_id=request_id,
            data={
                "lock_handle": new_handle,
                "old_lock_handle": event.lock_handle,
                "session_id": session.session_id,
                "recovery_generation": domain.generation,
                "range": rng.as_dict() if rng else None,
                "kind": kind.value,
                "fid": event.fid,
            },
        )
        try:
            self.replay_requests.add(request_id, decision, size_bytes=estimate_record(decision))
        except LimitExceeded as exc:
            self.locks.remove(new_handle)
            self.add_violation(
                ViolationCode.RESOURCE_LIMIT,
                event.at_s,
                str(exc),
                {"component": "replay_requests", "request_id": request_id},
            )
            return self._reject(
                RejectionCode.RESOURCE_LIMIT,
                "replay request registry hard limit reached; lock grant rolled back",
                event.at_s,
                request_id,
                violation_code=ViolationCode.RESOURCE_LIMIT,
            )
        return self._record(decision)

    def release_lock(self, event: ReleaseLockEvent) -> Decision:
        self._check_time(event.at_s)
        lock = self.locks.get(event.lock_handle)
        if lock is None:
            return self._reject(
                RejectionCode.UNKNOWN_LOCK_HANDLE,
                "cannot release unknown or already released lock handle",
                event.at_s,
                f"release:{event.lock_handle}",
                violation_code=ViolationCode.STALE_LOCK_HANDLE_USE,
                evidence={"lock_handle": event.lock_handle},
            )
        if lock.client_id != event.client_id:
            return self._reject(
                RejectionCode.LOCK_OWNER_MISMATCH,
                "only the lock owner may release a lock",
                event.at_s,
                f"release:{event.lock_handle}",
                violation_code=ViolationCode.EVICTED_SESSION_AUTHORIZATION,
                evidence={"lock_handle": event.lock_handle, "request_client": event.client_id},
            )
        if event.session_id is not None and lock.session_id != event.session_id:
            return self._reject(
                RejectionCode.LOCK_OWNER_MISMATCH,
                "release session does not match lock session incarnation",
                event.at_s,
                f"release:{event.lock_handle}",
            )
        domain = self._domain(lock.fsid)
        assert domain is not None
        if lock.status != LockStatus.ACTIVE or lock.recovery_generation != domain.generation:
            return self._reject(
                RejectionCode.STALE_LOCK_HANDLE,
                "old-generation or retired lock cannot be released as a current lock",
                event.at_s,
                f"release:{event.lock_handle}",
                violation_code=ViolationCode.STALE_LOCK_HANDLE_USE,
                evidence={"lock_handle": event.lock_handle, "status": lock.status.value},
            )
        lock.status = LockStatus.RELEASED
        self.locks.remove(event.lock_handle)
        return self._record(
            Decision(
                accepted=True,
                code=RejectionCode.OK,
                reason="lock released and removed from live ownership table",
                at_s=event.at_s,
                request_id=f"release:{event.lock_handle}",
                data={"lock_handle": event.lock_handle},
            )
        )

    def validate_lock_bundle(
        self,
        lock_handles: list[str],
        *,
        at_s: float,
        fsid: str,
        expected_generation: int | None = None,
        client_id: str | None = None,
        session_id: str | None = None,
    ) -> Decision:
        """Validate that directory/data locks in one path operation share a generation."""
        domain = self._domain(fsid)
        assert domain is not None
        generation = expected_generation or domain.generation
        seen_kinds: set[str] = set()
        records: list[LockRecord] = []
        for handle in lock_handles:
            lock = self.locks.get(handle)
            if lock is None:
                return self._reject(
                    RejectionCode.UNKNOWN_LOCK_HANDLE,
                    f"bundle lock {handle!r} is unknown",
                    at_s,
                    f"bundle:{','.join(lock_handles)}",
                    violation_code=ViolationCode.STALE_LOCK_HANDLE_USE,
                    evidence={"handles": lock_handles, "missing": handle},
                )
            if lock.fsid != fsid:
                return self._reject(
                    RejectionCode.CROSS_GENERATION_LOCK_BUNDLE,
                    "lock bundle crosses filesystems",
                    at_s,
                    f"bundle:{','.join(lock_handles)}",
                )
            if client_id is not None and lock.client_id != client_id:
                return self._reject(
                    RejectionCode.LOCK_OWNER_MISMATCH,
                    "lock bundle contains locks owned by different clients",
                    at_s,
                    f"bundle:{','.join(lock_handles)}",
                )
            if session_id is not None and lock.session_id != session_id:
                return self._reject(
                    RejectionCode.LOCK_OWNER_MISMATCH,
                    "lock bundle contains locks from different session incarnations",
                    at_s,
                    f"bundle:{','.join(lock_handles)}",
                )
            if (
                lock.status != LockStatus.ACTIVE
                or lock.recovery_generation != generation
                or lock.recovery_generation != domain.generation
            ):
                return self._reject(
                    RejectionCode.CROSS_GENERATION_LOCK_BUNDLE,
                    "directory and file data locks must belong to the same current recovery generation",
                    at_s,
                    f"bundle:{','.join(lock_handles)}",
                    violation_code=ViolationCode.CROSS_GENERATION_BINDING,
                    evidence={
                        "handles": lock_handles,
                        "handle": handle,
                        "lock_generation": lock.recovery_generation,
                        "expected_generation": generation,
                        "current_generation": domain.generation,
                        "status": lock.status.value,
                        "kinds": [item.kind.value for item in records + [lock]],
                    },
                )
            seen_kinds.add(lock.kind.value)
            records.append(lock)
        return self._record(
            Decision(
                accepted=True,
                code=RejectionCode.OK,
                reason="lock bundle shares one recovery generation and owner",
                at_s=at_s,
                request_id=f"bundle:{','.join(lock_handles)}",
                data={"generation": generation, "handles": lock_handles, "kinds": sorted(seen_kinds)},
            )
        )

    # ------------------------------------------------------------------
    # Dirty page and writeback replay
    # ------------------------------------------------------------------

    @staticmethod
    def _page_key(fsid: str, fid: str, offset: int) -> str:
        return f"{fsid}:{fid}:offset:{offset}"

    def _digest_pages(self, pages: list[PageWrite]) -> str:
        digest = hashlib.sha256()
        for page in sorted(pages, key=lambda item: (item.offset, item.page_id)):
            digest.update(str(page.offset).encode())
            digest.update(str(page.dirty_version).encode())
            digest.update(page.data)
        return digest.hexdigest()

    def submit_writeback(self, event: WritebackEvent) -> Decision:
        self._check_time(event.at_s)
        request_id = event.request_id or event.writeback_id
        if not event.writeback_id or not event.client_id or not event.fid or not event.lock_handle:
            return self._reject(
                RejectionCode.INVALID_INPUT,
                "writeback requires writeback_id, client_id, fid and lock_handle",
                event.at_s,
                request_id,
            )
        if not event.pages:
            return self._reject(RejectionCode.INVALID_INPUT, "writeback has no pages", event.at_s, request_id)
        for page in event.pages:
            try:
                page.validate()
            except ValueError as exc:
                return self._reject(RejectionCode.INVALID_INPUT, str(exc), event.at_s, request_id)

        domain = self._domain(event.fsid)
        assert domain is not None
        if domain.phase == RecoveryPhase.FAILED:
            return self._reject(
                RejectionCode.RECOVERY_FAILED_CLOSED,
                "filesystem recovery failed closed",
                event.at_s,
                request_id,
            )

        prior = self.writebacks.get(event.writeback_id)
        if isinstance(prior, WritebackRecord):
            self.add_violation(
                ViolationCode.DUPLICATE_WRITEBACK_EFFECT,
                event.at_s,
                "writeback ID replayed; original idempotent result is reused",
                {"writeback_id": event.writeback_id, "original_accepted": prior.accepted},
            )
            return self._record(
                Decision(
                    accepted=prior.accepted,
                    code=prior.code,
                    reason=f"duplicate writeback {event.writeback_id}: {prior.reason}",
                    at_s=event.at_s,
                    request_id=request_id,
                    duplicate=True,
                    data={
                        "writeback_id": event.writeback_id,
                        "new_inode_version": prior.new_inode_version,
                        "digest": prior.digest,
                    },
                    violation_codes=[ViolationCode.DUPLICATE_WRITEBACK_EFFECT],
                )
            )

        session, error = self._resolve_session(
            client_id=event.client_id,
            fsid=event.fsid,
            session_id=event.session_id,
            at_s=event.at_s,
            request_id=request_id,
        )
        if error is not None or session is None:
            return error

        if session.state == SessionState.EVICTED:
            return self._reject(
                RejectionCode.SESSION_EVICTED,
                "evicted client cannot replay dirty writebacks",
                event.at_s,
                request_id,
                violation_code=ViolationCode.EVICTED_SESSION_AUTHORIZATION,
                evidence={
                    "writeback_id": event.writeback_id,
                    "session_id": session.session_id,
                    "current_generation": domain.generation,
                },
            )

        claimed_generation = event.recovery_generation if event.recovery_generation is not None else domain.generation
        if claimed_generation != domain.generation or not session.is_authorized(domain.generation):
            return self._reject(
                RejectionCode.STALE_RECOVERY_GENERATION,
                "writeback session/generation is stale; client must revalidate",
                event.at_s,
                request_id,
                violation_code=ViolationCode.STALE_GENERATION_REQUEST,
                evidence={
                    "writeback_id": event.writeback_id,
                    "claimed_generation": claimed_generation,
                    "current_generation": domain.generation,
                    "session_state": session.state.value,
                },
            )

        lock = self.locks.get(event.lock_handle)
        if lock is None:
            return self._reject(
                RejectionCode.UNKNOWN_LOCK_HANDLE,
                "writeback references an unknown lock handle",
                event.at_s,
                request_id,
                violation_code=ViolationCode.STALE_LOCK_HANDLE_USE,
                evidence={"writeback_id": event.writeback_id, "lock_handle": event.lock_handle},
            )
        if (
            lock.client_id != event.client_id
            or lock.session_id != session.session_id
            or lock.fsid != event.fsid
            or lock.fid != event.fid
            or lock.kind != ResourceKind.FILE_DATA
        ):
            return self._reject(
                RejectionCode.LOCK_OWNER_MISMATCH,
                "writeback lock fingerprint/owner does not match the writeback",
                event.at_s,
                request_id,
                violation_code=ViolationCode.EVICTED_SESSION_AUTHORIZATION,
                evidence={"writeback_id": event.writeback_id, "lock_handle": event.lock_handle},
            )
        if lock.status != LockStatus.ACTIVE or lock.recovery_generation != domain.generation:
            return self._reject(
                RejectionCode.STALE_LOCK_HANDLE,
                "writeback uses a retired/old-generation lock handle",
                event.at_s,
                request_id,
                violation_code=ViolationCode.STALE_LOCK_HANDLE_USE,
                evidence={
                    "writeback_id": event.writeback_id,
                    "lock_handle": event.lock_handle,
                    "status": lock.status.value,
                    "lock_generation": lock.recovery_generation,
                },
            )
        for page in event.pages:
            if lock.rng is not None and not lock.rng.covers(page.offset, page.length):
                return self._reject(
                    RejectionCode.LOCK_RANGE_NOT_COVERED,
                    "dirty page lies outside the granted extent lock",
                    event.at_s,
                    request_id,
                    violation_code=ViolationCode.LOCK_OWNER_OVERLAP,
                    evidence={
                        "writeback_id": event.writeback_id,
                        "page": {"offset": page.offset, "length": page.length},
                        "range": lock.rng.as_dict(),
                    },
                )

        current_version = domain.inode_versions.get(event.fid)
        if event.expected_inode_version is None:
            return self._reject(
                RejectionCode.INVALID_INPUT,
                "writeback must carry expected_inode_version for optimistic consistency",
                event.at_s,
                request_id,
            )
        if current_version is not None and event.expected_inode_version != current_version:
            return self._reject(
                RejectionCode.INODE_VERSION_MISMATCH,
                "writeback inode version diverged from recovered authoritative version",
                event.at_s,
                request_id,
                violation_code=ViolationCode.INODE_VERSION_DIVERGENCE,
                evidence={
                    "writeback_id": event.writeback_id,
                    "fid": event.fid,
                    "expected_version": event.expected_inode_version,
                    "current_version": current_version,
                },
            )

        seen_in_batch: set[str] = set()
        planned_pages: list[tuple[str, PageWrite, Any]] = []
        new_page_count = 0
        added_bytes = 0
        for page in event.pages:
            key = self._page_key(event.fsid, event.fid, page.offset)
            if key in seen_in_batch:
                return self._reject(
                    RejectionCode.DUPLICATE_PAGE_IN_BATCH,
                    "same offset appears twice in one writeback batch",
                    event.at_s,
                    request_id,
                    violation_code=ViolationCode.DUPLICATE_DIRTY_PAGE_REPLAY,
                    evidence={"writeback_id": event.writeback_id, "page_key": key},
                )
            seen_in_batch.add(key)
            existing = self.dirty_pages.get(key)
            if existing is not None:
                if existing.dirty_version == page.dirty_version:
                    return self._reject(
                        RejectionCode.DUPLICATE_PAGE_REPLAY,
                        "identical dirty page generation is already represented or replayed",
                        event.at_s,
                        request_id,
                        violation_code=ViolationCode.DUPLICATE_DIRTY_PAGE_REPLAY,
                        evidence={
                            "writeback_id": event.writeback_id,
                            "page_key": key,
                            "existing_writeback": existing.writeback_id,
                            "dirty_version": page.dirty_version,
                        },
                    )
                if page.dirty_version < existing.dirty_version:
                    return self._reject(
                        RejectionCode.STALE_PAGE_VERSION,
                        "page dirty version is older than the currently tracked page",
                        event.at_s,
                        request_id,
                        violation_code=ViolationCode.STALE_PAGE_VERSION,
                        evidence={"page_key": key, "requested": page.dirty_version, "current": existing.dirty_version},
                    )
            else:
                new_page_count += 1
            candidate = DirtyPage(
                page_key=key,
                fid=event.fid,
                page_id=page.page_id,
                offset=page.offset,
                data=page.data,
                dirty_version=page.dirty_version,
                writeback_id=event.writeback_id,
                state=PageState.IN_FLIGHT,
                updated_at_s=event.at_s,
            )
            planned_pages.append((key, page, candidate))
            added_bytes += candidate.estimated_size() - (
                self.dirty_pages[key].estimated_size() if key in self.dirty_pages else 0
            )

        if len(self.dirty_pages) + new_page_count > self.limits.max_dirty_pages:
            return self._reject(
                RejectionCode.RESOURCE_LIMIT,
                "dirty page entry cap would be exceeded",
                event.at_s,
                request_id,
                violation_code=ViolationCode.RESOURCE_LIMIT,
                evidence={"current": len(self.dirty_pages), "new": new_page_count, "cap": self.limits.max_dirty_pages},
            )
        if self.dirty_pages.used_bytes + added_bytes > self.limits.max_dirty_page_bytes:
            return self._reject(
                RejectionCode.RESOURCE_LIMIT,
                "dirty page byte cap would be exceeded",
                event.at_s,
                request_id,
                violation_code=ViolationCode.RESOURCE_LIMIT,
                evidence={
                    "current_bytes": self.dirty_pages.used_bytes,
                    "added_bytes": added_bytes,
                    "cap_bytes": self.limits.max_dirty_page_bytes,
                },
            )

        new_version = (current_version if current_version is not None else event.expected_inode_version) + 1
        digest = self._digest_pages(event.pages)
        record = WritebackRecord(
            writeback_id=event.writeback_id,
            request_id=request_id,
            client_id=event.client_id,
            session_id=session.session_id,
            fsid=event.fsid,
            fid=event.fid,
            lock_handle=event.lock_handle,
            recovery_generation=domain.generation,
            expected_inode_version=event.expected_inode_version,
            pages=list(event.pages),
            accepted=True,
            code=RejectionCode.OK,
            reason="writeback validated against lock generation, range and inode version",
            at_s=event.at_s,
            new_inode_version=new_version,
            digest=digest,
            applied_page_keys=[item[0] for item in planned_pages],
        )
        try:
            self.writebacks.add(event.writeback_id, record, size_bytes=record.estimated_size())
            for key, _page, candidate in planned_pages:
                candidate.state = PageState.APPLIED
                self.dirty_pages.put(key, candidate, size_bytes=candidate.estimated_size())
        except LimitExceeded as exc:
            self.writebacks.discard(event.writeback_id)
            for key, _page, candidate in planned_pages:
                if self.dirty_pages.get(key) is not None and self.dirty_pages[key].writeback_id == event.writeback_id:
                    self.dirty_pages.discard(key)
            self.add_violation(
                ViolationCode.RESOURCE_LIMIT,
                event.at_s,
                str(exc),
                {"component": "writeback_or_pages", "writeback_id": event.writeback_id},
            )
            return self._reject(
                RejectionCode.RESOURCE_LIMIT,
                "writeback resource cap failed closed",
                event.at_s,
                request_id,
                violation_code=ViolationCode.RESOURCE_LIMIT,
            )

        canonical_digest = self.oracle.apply_writeback(record)
        record.digest = canonical_digest or digest
        domain.inode_versions[event.fid] = new_version
        session.last_event_at_s = event.at_s

        return self._record(
            Decision(
                accepted=True,
                code=RejectionCode.OK,
                reason="writeback applied exactly once and version advanced",
                at_s=event.at_s,
                request_id=request_id,
                data={
                    "writeback_id": event.writeback_id,
                    "applied_pages": len(event.pages),
                    "new_inode_version": new_version,
                    "digest": record.digest,
                    "canonical_digest": canonical_digest,
                },
            )
        )

    def ack_writeback(self, event: AckWritebackEvent) -> Decision:
        self._check_time(event.at_s)
        record = self.writebacks.get(event.writeback_id)
        if record is None:
            return self._reject(
                RejectionCode.UNKNOWN_LOCK_HANDLE,
                "ack for unknown writeback",
                event.at_s,
                event.writeback_id,
            )
        if not record.accepted:
            return self._record(
                Decision(
                    accepted=False,
                    code=record.code,
                    reason=f"cannot ack rejected writeback: {record.reason}",
                    at_s=event.at_s,
                    request_id=event.writeback_id,
                )
            )
        removed = 0
        for key in record.applied_page_keys:
            page = self.dirty_pages.get(key)
            if page is not None and page.writeback_id == record.writeback_id:
                page.state = PageState.DURABLE
                self.dirty_pages.remove(key)
                removed += 1
        record.acked = True
        return self._record(
            Decision(
                accepted=True,
                code=RejectionCode.OK,
                reason="writeback acknowledged durable; dirty page records retired",
                at_s=event.at_s,
                request_id=event.writeback_id,
                data={"writeback_id": event.writeback_id, "retired_pages": removed},
            )
        )

    # ------------------------------------------------------------------
    # Directory namespace mutations
    # ------------------------------------------------------------------

    def submit_directory_mutation(self, event: DirectoryMutationEvent) -> Decision:
        self._check_time(event.at_s)
        if not event.mutation_id or not event.client_id or not event.dir_fid or not event.name:
            return self._reject(RejectionCode.INVALID_INPUT, "directory mutation requires identity fields", event.at_s, event.mutation_id)
        try:
            operation = event.operation if isinstance(event.operation, MutationOperation) else MutationOperation(event.operation)
        except ValueError as exc:
            return self._reject(RejectionCode.INVALID_INPUT, str(exc), event.at_s, event.mutation_id)

        domain = self._domain(event.fsid)
        assert domain is not None
        prior = self.mutations.get(event.mutation_id)
        if isinstance(prior, DirectoryMutationRecord):
            self.add_violation(
                ViolationCode.DUPLICATE_WRITEBACK_EFFECT,
                event.at_s,
                "directory mutation ID replayed; original effect is not repeated",
                {"mutation_id": event.mutation_id},
            )
            return self._record(
                Decision(
                    accepted=prior.accepted,
                    code=prior.code,
                    reason=f"duplicate directory mutation {event.mutation_id}",
                    at_s=event.at_s,
                    request_id=event.mutation_id,
                    duplicate=True,
                    data={"mutation_id": event.mutation_id, "new_dir_version": prior.new_dir_version},
                    violation_codes=[ViolationCode.DUPLICATE_WRITEBACK_EFFECT],
                )
            )

        session, error = self._resolve_session(
            client_id=event.client_id,
            fsid=event.fsid,
            session_id=event.session_id,
            at_s=event.at_s,
            request_id=event.mutation_id,
        )
        if error is not None or session is None:
            return error

        if session.state == SessionState.EVICTED:
            return self._reject(
                RejectionCode.SESSION_EVICTED,
                "evicted client cannot modify directory state",
                event.at_s,
                event.mutation_id,
                violation_code=ViolationCode.EVICTED_SESSION_AUTHORIZATION,
                evidence={"mutation_id": event.mutation_id, "session_id": session.session_id},
            )

        claimed_generation = event.recovery_generation if event.recovery_generation is not None else domain.generation
        if claimed_generation != domain.generation or not session.is_authorized(domain.generation):
            return self._reject(
                RejectionCode.STALE_RECOVERY_GENERATION,
                "directory mutation uses a stale session or recovery generation",
                event.at_s,
                event.mutation_id,
                violation_code=ViolationCode.STALE_GENERATION_REQUEST,
                evidence={"mutation_id": event.mutation_id, "claimed": claimed_generation, "current": domain.generation},
            )

        handles = [event.directory_lock_handle]
        if event.data_lock_handle:
            handles.append(event.data_lock_handle)
        bundle = self.validate_lock_bundle(
            handles,
            at_s=event.at_s,
            fsid=event.fsid,
            expected_generation=domain.generation,
            client_id=event.client_id,
            session_id=session.session_id,
        )
        if not bundle.accepted:
            return bundle

        directory_lock = self.locks.get(event.directory_lock_handle)
        assert directory_lock is not None
        if directory_lock.kind != ResourceKind.DIRECTORY or directory_lock.fid != event.dir_fid:
            return self._reject(
                RejectionCode.LOCK_FINGERPRINT_MISMATCH,
                "directory lock does not protect the named directory inode",
                event.at_s,
                event.mutation_id,
                violation_code=ViolationCode.CROSS_GENERATION_BINDING,
                evidence={"dir_fid": event.dir_fid, "lock_fid": directory_lock.fid, "lock_kind": directory_lock.kind.value},
            )

        current_dir_version = domain.directory_versions.get(event.dir_fid)
        if event.expected_dir_version is None:
            return self._reject(
                RejectionCode.INVALID_INPUT,
                "directory mutation requires expected_dir_version",
                event.at_s,
                event.mutation_id,
            )
        if current_dir_version is not None and event.expected_dir_version != current_dir_version:
            return self._reject(
                RejectionCode.DIRECTORY_VERSION_MISMATCH,
                "directory version changed during recovery; client must revalidate directory entries",
                event.at_s,
                event.mutation_id,
                violation_code=ViolationCode.DIRECTORY_VERSION_DIVERGENCE,
                evidence={
                    "dir_fid": event.dir_fid,
                    "requested_version": event.expected_dir_version,
                    "current_version": current_dir_version,
                },
            )

        entries = self.oracle.directory_entries(event.fsid, event.dir_fid)
        if operation in {MutationOperation.CREATE, MutationOperation.MKDIR} and event.name in entries:
            return self._reject(
                RejectionCode.DIR_ENTRY_EXISTS,
                "directory entry already exists",
                event.at_s,
                event.mutation_id,
                evidence={"dir_fid": event.dir_fid, "name": event.name, "existing": entries[event.name]},
            )
        if operation in {MutationOperation.UNLINK, MutationOperation.RENAME} and event.name not in entries:
            return self._reject(
                RejectionCode.DIR_ENTRY_MISSING,
                "source directory entry is missing",
                event.at_s,
                event.mutation_id,
                evidence={"dir_fid": event.dir_fid, "name": event.name},
            )

        new_dir_version = event.expected_dir_version + 1
        record = DirectoryMutationRecord(
            mutation_id=event.mutation_id,
            request_id=event.mutation_id,
            client_id=event.client_id,
            session_id=session.session_id,
            fsid=event.fsid,
            dir_fid=event.dir_fid,
            name=event.name,
            operation=operation,
            directory_lock_handle=event.directory_lock_handle,
            data_lock_handle=event.data_lock_handle,
            recovery_generation=domain.generation,
            expected_dir_version=event.expected_dir_version,
            accepted=True,
            code=RejectionCode.OK,
            reason="directory mutation protected by same-generation directory/data lock bundle",
            at_s=event.at_s,
            target_name=event.target_name,
            target_fid=event.target_fid,
            new_dir_version=new_dir_version,
            expected_inode_version=event.expected_inode_version,
        )
        try:
            self.mutations.add(event.mutation_id, record, size_bytes=record.estimated_size())
        except LimitExceeded as exc:
            self.add_violation(ViolationCode.RESOURCE_LIMIT, event.at_s, str(exc), {"component": "mutations"})
            return self._reject(
                RejectionCode.RESOURCE_LIMIT,
                "directory mutation registry cap reached",
                event.at_s,
                event.mutation_id,
                violation_code=ViolationCode.RESOURCE_LIMIT,
            )
        self.oracle.apply_mutation(record)
        domain.directory_versions[event.dir_fid] = new_dir_version
        session.last_event_at_s = event.at_s
        return self._record(
            Decision(
                accepted=True,
                code=RejectionCode.OK,
                reason="directory state advanced under a consistent generation barrier",
                at_s=event.at_s,
                request_id=event.mutation_id,
                data={
                    "new_dir_version": new_dir_version,
                    "entries": self.oracle.directory_entries(event.fsid, event.dir_fid),
                },
            )
        )

    # ------------------------------------------------------------------
    # Orchestration and inspection
    # ------------------------------------------------------------------

    def process(self, events: list[Any]) -> list[Decision]:
        produced: list[Decision] = []
        for event in events:
            self.processed_events += 1
            if isinstance(event, Tick):
                self.tick(event.at_s)
            elif isinstance(event, Failover):
                produced.append(self.failover(event))
            elif isinstance(event, EvictClient):
                produced.append(self.evict_client(event))
            elif isinstance(event, ConnectClient):
                produced.append(self.connect_client(event))
            elif isinstance(event, RevalidateClient):
                produced.append(self.revalidate_client(event))
            elif isinstance(event, LockEvent):
                produced.append(self.acquire_lock(event))
            elif isinstance(event, ReleaseLockEvent):
                produced.append(self.release_lock(event))
            elif isinstance(event, WritebackEvent):
                produced.append(self.submit_writeback(event))
            elif isinstance(event, AckWritebackEvent):
                produced.append(self.ack_writeback(event))
            elif isinstance(event, DirectoryMutationEvent):
                produced.append(self.submit_directory_mutation(event))
            elif isinstance(event, CompleteRecovery):
                produced.append(self.complete_recovery(event))
            else:
                raise InvalidEvent(f"unknown event type: {type(event).__name__}")
        return produced

    def safety_violations(self) -> list[Violation]:
        return list(self.violations)

    def violation_codes_list(self) -> list[str]:
        return [item.code for item in self.violations]

    def active_locks(self, fsid: str | None = None) -> list[LockRecord]:
        return [
            lock
            for lock in self.locks.values()
            if lock.status == LockStatus.ACTIVE and (fsid is None or lock.fsid == fsid)
        ]

    def usage(self) -> Usage:
        active_sessions = sum(1 for session in self.sessions.values() if session.state == SessionState.ACTIVE)
        active_locks = sum(1 for lock in self.locks.values() if lock.status == LockStatus.ACTIVE)
        accepted_writebacks = sum(1 for record in self.writebacks.values() if record.accepted)
        accounted_bytes = (
            self.sessions.used_bytes
            + self.locks.used_bytes
            + self.replay_requests.used_bytes
            + self.writebacks.used_bytes
            + self.dirty_pages.used_bytes
            + self.mutations.used_bytes
        )
        return Usage(
            sessions=len(self.sessions),
            active_sessions=active_sessions,
            locks_total=len(self.locks),
            active_locks=active_locks,
            replay_requests=len(self.replay_requests),
            writebacks=len(self.writebacks),
            accepted_writebacks=accepted_writebacks,
            dirty_pages=len(self.dirty_pages),
            directory_mutations=len(self.mutations),
            accounted_bytes=accounted_bytes,
            limits=self.limits.as_dict(),
        )

    def assert_invariants(self) -> list[str]:
        errors: list[str] = []
        usage = self.usage()
        if not usage.within_limits():
            errors.append("resource usage exceeds hard limits")

        by_resource: dict[tuple[str, str, str], list[LockRecord]] = defaultdict(list)
        for lock in self.locks.values():
            if lock.status != LockStatus.ACTIVE:
                continue
            domain = self.domains.get(lock.fsid)
            if domain is None or lock.recovery_generation != domain.generation:
                errors.append(f"active lock {lock.lock_handle} belongs to a stale recovery generation")
            session = self.sessions.get(lock.session_id)
            if session is None or session.state != SessionState.ACTIVE or session.recovery_generation != lock.recovery_generation:
                errors.append(f"active lock {lock.lock_handle} has no authorized current session")
            by_resource[lock.resource_key].append(lock)

        for resource_key, records in by_resource.items():
            for index, left in enumerate(records):
                for right in records[index + 1 :]:
                    if left.client_id == right.client_id and left.session_id == right.session_id:
                        continue
                    if self._mode_conflicts(left.mode, right.mode) and left.rng.overlaps(right.rng):
                        errors.append(
                            f"duplicate active owner for {resource_key}: "
                            f"{left.lock_handle}({left.client_id}) vs {right.lock_handle}({right.client_id})"
                        )

        for oracle_violation in self.oracle.assert_safe():
            errors.append(f"oracle:{oracle_violation.code}:{oracle_violation.message}")
        for violation in self.violations:
            if not violation.blocked:
                errors.append(f"unblocked violation:{violation.code}")
        return errors

    def recoverable_state(self) -> dict[str, Any]:
        return {
            "now_s": self.now_s,
            "processed_events": self.processed_events,
            "domains": {
                fsid: {
                    "generation": domain.generation,
                    "phase": domain.phase.value,
                    "recovery_count": domain.recovery_count,
                    "recovery_duration_s": domain.recovery_duration_s,
                    "inode_versions": dict(domain.inode_versions),
                    "directory_versions": dict(domain.directory_versions),
                }
                for fsid, domain in self.domains.items()
            },
            "sessions": [
                {
                    "session_id": session.session_id,
                    "client_id": session.client_id,
                    "fsid": session.fsid,
                    "epoch": session.session_epoch,
                    "state": session.state.value,
                    "generation": session.recovery_generation,
                }
                for session in self.sessions.values()
            ],
            "active_locks": [
                {
                    "handle": lock.lock_handle,
                    "client_id": lock.client_id,
                    "session_id": lock.session_id,
                    "fsid": lock.fsid,
                    "fid": lock.fid,
                    "kind": lock.kind.value,
                    "range": lock.rng.as_dict() if lock.rng else None,
                    "generation": lock.recovery_generation,
                    "old_handle": lock.old_lock_handle,
                }
                for lock in self.active_locks()
            ],
            "dirty_pages": len(self.dirty_pages),
            "writebacks": len(self.writebacks),
            "violation_counts": dict(self.violation_counts),
            "usage": self.usage().as_dict(),
        }
