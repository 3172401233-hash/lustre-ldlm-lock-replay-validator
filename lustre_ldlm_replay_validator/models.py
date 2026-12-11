"""Domain models for offline Lustre LDLM recovery replay validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


RECOVERY_DEADLINE_S = 5.0
THROUGHPUT_MIN_RATIO = 0.75
P99_MAX_RATIO = 1.20
UINT64_MAX = (1 << 64) - 1
FULL_RANGE = None  # A directory/inode lock covers the whole resource.


class ResourceKind(str, Enum):
    FILE_DATA = "file_data"
    DIRECTORY = "directory"


class LockMode(str, Enum):
    EXCLUSIVE = "EX"
    WRITE = "PW"
    SHARED = "PR"


class SessionState(str, Enum):
    ACTIVE = "active"
    RECOVERING = "recovering"
    REVALIDATING = "revalidating"
    EVICTED = "evicted"


class RecoveryPhase(str, Enum):
    ACTIVE = "active"
    RECOVERING = "recovering"
    COMPLETE = "complete"
    FAILED = "failed"


class LockStatus(str, Enum):
    ACTIVE = "active"
    SUPERSEDED = "superseded"
    RETIRED = "retired"
    RELEASED = "released"


class PageState(str, Enum):
    IN_FLIGHT = "in_flight"
    APPLIED = "applied"
    DURABLE = "durable"
    QUARANTINED = "quarantined"


class WritebackState(str, Enum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    DURABLE = "durable"


class MutationOperation(str, Enum):
    CREATE = "create"
    MKDIR = "mkdir"
    UNLINK = "unlink"
    RENAME = "rename"


@dataclass(frozen=True)
class Range:
    """Half-open byte range ``[start, end)``."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if not isinstance(self.start, int) or not isinstance(self.end, int):
            raise ValueError("range endpoints must be integers")
        if self.start < 0 or self.end <= self.start or self.end > UINT64_MAX + 1:
            raise ValueError(f"invalid half-open range: {self.start}:{self.end}")

    @property
    def length(self) -> int:
        return self.end - self.start

    def overlaps(self, other: Range | None) -> bool:
        if other is None:
            return True
        return self.start < other.end and other.start < self.end

    def covers(self, offset: int, length: int) -> bool:
        return offset >= self.start and offset + length <= self.end

    def as_dict(self) -> dict[str, int]:
        return {"start": self.start, "end": self.end, "length": self.length}


@dataclass(frozen=True)
class ResourceLimits:
    """Hard caps for every long-lived replay-related collection."""

    max_filesystems: int = 64
    max_sessions: int = 512
    max_locks: int = 4096
    max_replay_requests: int = 8192
    max_writebacks: int = 8192
    max_dirty_pages: int = 32768
    max_directory_mutations: int = 2048
    max_violation_samples: int = 8192
    max_session_bytes: int = 4 * 1024 * 1024
    max_lock_bytes: int = 16 * 1024 * 1024
    max_replay_bytes: int = 16 * 1024 * 1024
    max_writeback_bytes: int = 32 * 1024 * 1024
    max_dirty_page_bytes: int = 64 * 1024 * 1024
    max_mutation_bytes: int = 16 * 1024 * 1024
    max_total_accounted_bytes: int = 128 * 1024 * 1024
    recovery_deadline_s: float = RECOVERY_DEADLINE_S
    throughput_min_ratio: float = THROUGHPUT_MIN_RATIO
    p99_max_ratio: float = P99_MAX_RATIO

    def validate(self) -> "ResourceLimits":
        positive = {
            "max_filesystems": self.max_filesystems,
            "max_sessions": self.max_sessions,
            "max_locks": self.max_locks,
            "max_replay_requests": self.max_replay_requests,
            "max_writebacks": self.max_writebacks,
            "max_dirty_pages": self.max_dirty_pages,
            "max_directory_mutations": self.max_directory_mutations,
            "max_violation_samples": self.max_violation_samples,
        }
        for name, value in positive.items():
            if value <= 0:
                raise ValueError(f"{name} must be positive")
        byte_limits = {
            "max_session_bytes": self.max_session_bytes,
            "max_lock_bytes": self.max_lock_bytes,
            "max_replay_bytes": self.max_replay_bytes,
            "max_writeback_bytes": self.max_writeback_bytes,
            "max_dirty_page_bytes": self.max_dirty_page_bytes,
            "max_mutation_bytes": self.max_mutation_bytes,
            "max_total_accounted_bytes": self.max_total_accounted_bytes,
        }
        for name, value in byte_limits.items():
            if value <= 0:
                raise ValueError(f"{name} must be positive")
        if not 0 < self.recovery_deadline_s <= 30:
            raise ValueError("recovery deadline must be within (0, 30] seconds")
        if not 0 < self.throughput_min_ratio <= 1:
            raise ValueError("throughput floor must be in (0, 1]")
        if self.p99_max_ratio < 1:
            raise ValueError("P99 increase limit must be at least 1.0")
        return self

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class ClientSession:
    session_id: str
    client_id: str
    fsid: str
    session_epoch: int = 1
    state: SessionState = SessionState.ACTIVE
    recovery_generation: int = 1
    created_at_s: float = 0.0
    last_event_at_s: float = 0.0
    cache_generation: int = 0
    revalidated_at_s: float | None = None

    def is_authorized(self, generation: int) -> bool:
        return (
            self.state == SessionState.ACTIVE
            and self.recovery_generation == generation
        )

    def estimated_size(self) -> int:
        return estimate_record(self)


@dataclass
class LockRecord:
    lock_handle: str
    request_id: str
    client_id: str
    session_id: str
    fsid: str
    fid: str
    kind: ResourceKind
    recovery_generation: int
    mode: LockMode = LockMode.EXCLUSIVE
    rng: Range | None = None
    inode_version: int | None = None
    directory_version: int | None = None
    status: LockStatus = LockStatus.ACTIVE
    granted_at_s: float = 0.0
    old_lock_handle: str | None = None

    @property
    def resource_key(self) -> tuple[str, str, str]:
        return (self.fsid, self.kind.value, self.fid)

    def fingerprint(self) -> tuple[Any, ...]:
        return (
            self.fsid,
            self.kind.value,
            self.fid,
            self.rng.as_dict() if self.rng is not None else None,
            self.mode.value,
            self.inode_version,
            self.directory_version,
        )

    def is_current_active(self, generation: int) -> bool:
        return (
            self.status == LockStatus.ACTIVE
            and self.recovery_generation == generation
        )

    def estimated_size(self) -> int:
        return estimate_record(self)


@dataclass(frozen=True)
class PageWrite:
    page_id: str
    offset: int
    data: bytes
    dirty_version: int = 1

    @property
    def length(self) -> int:
        return len(self.data)

    def validate(self, file_size: int | None = None) -> None:
        if not self.page_id:
            raise ValueError("page_id is required")
        if self.offset < 0 or self.length <= 0:
            raise ValueError("page offset and length must be positive")
        if self.dirty_version <= 0:
            raise ValueError("dirty_version must be positive")
        if file_size is not None and self.offset + self.length > file_size:
            raise ValueError("page extends beyond modeled file")


@dataclass
class DirtyPage:
    page_key: str
    fid: str
    page_id: str
    offset: int
    data: bytes
    dirty_version: int
    writeback_id: str
    state: PageState = PageState.IN_FLIGHT
    updated_at_s: float = 0.0

    @property
    def length(self) -> int:
        return len(self.data)

    def estimated_size(self) -> int:
        return 128 + len(self.data) + len(self.page_key) + len(self.page_id)


@dataclass
class WritebackRecord:
    writeback_id: str
    request_id: str
    client_id: str
    session_id: str
    fsid: str
    fid: str
    lock_handle: str
    recovery_generation: int
    expected_inode_version: int
    pages: list[PageWrite] = field(default_factory=list)
    accepted: bool = False
    code: str = "OK"
    reason: str = ""
    at_s: float = 0.0
    new_inode_version: int | None = None
    digest: str | None = None
    acked: bool = False
    applied_page_keys: list[str] = field(default_factory=list)

    def estimated_size(self) -> int:
        return 256 + sum(128 + page.length for page in self.pages)


@dataclass
class DirectoryMutationRecord:
    mutation_id: str
    request_id: str
    client_id: str
    session_id: str
    fsid: str
    dir_fid: str
    name: str
    operation: MutationOperation
    directory_lock_handle: str
    recovery_generation: int
    expected_dir_version: int
    accepted: bool
    code: str
    reason: str
    at_s: float
    data_lock_handle: str | None = None
    expected_inode_version: int | None = None
    target_name: str | None = None
    target_fid: str | None = None
    new_dir_version: int | None = None

    def estimated_size(self) -> int:
        return estimate_record(self) + len(self.name) * 2


@dataclass
class Violation:
    code: str
    at_s: float
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)
    blocked: bool = True
    severity: str = "critical"

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "at_s": self.at_s,
            "message": self.message,
            "evidence": self.evidence,
            "blocked": self.blocked,
            "severity": self.severity,
        }


@dataclass
class Decision:
    accepted: bool
    code: str
    reason: str
    at_s: float = 0.0
    request_id: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    violation_codes: list[str] = field(default_factory=list)
    duplicate: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "code": self.code,
            "reason": self.reason,
            "at_s": self.at_s,
            "request_id": self.request_id,
            "data": self.data,
            "violation_codes": self.violation_codes,
            "duplicate": self.duplicate,
        }


@dataclass
class Usage:
    sessions: int
    active_sessions: int
    locks_total: int
    active_locks: int
    replay_requests: int
    writebacks: int
    accepted_writebacks: int
    dirty_pages: int
    directory_mutations: int
    accounted_bytes: int
    limits: dict[str, Any]

    def within_limits(self) -> bool:
        return (
            self.sessions <= self.limits["max_sessions"]
            and self.locks_total <= self.limits["max_locks"]
            and self.replay_requests <= self.limits["max_replay_requests"]
            and self.writebacks <= self.limits["max_writebacks"]
            and self.dirty_pages <= self.limits["max_dirty_pages"]
            and self.directory_mutations <= self.limits["max_directory_mutations"]
            and self.accounted_bytes <= self.limits["max_total_accounted_bytes"]
        )

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def estimate_record(value: Any, *, default: int = 128) -> int:
    """Conservative dataclass/object size estimate used by bounded maps."""
    if value is None:
        return 0
    if isinstance(value, str):
        return len(value.encode("utf-8")) + 49
    if isinstance(value, (bytes, bytearray)):
        return len(value) + 33
    if isinstance(value, (int, float, bool)):
        return 32
    if hasattr(value, "__dataclass_fields__"):
        total = default
        for field_info in value.__dataclass_fields__.values():
            total += estimate_record(getattr(value, field_info.name), default=32)
        return total
    if isinstance(value, (list, tuple, set)):
        return sum(estimate_record(item, default=default) for item in value) + 56
    if isinstance(value, dict):
        return sum(
            estimate_record(key, default=default) + estimate_record(item, default=default)
            for key, item in value.items()
        ) + 64
    return default


# ---------------------------------------------------------------------------
# Input events
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Tick:
    at_s: float


@dataclass(frozen=True)
class Failover:
    at_s: float
    fsid: str = "lustre"
    new_generation: int | None = None
    durable: bool = True


@dataclass(frozen=True)
class EvictClient:
    client_id: str
    at_s: float
    fsid: str = "lustre"
    session_id: str | None = None


@dataclass(frozen=True)
class ConnectClient:
    client_id: str
    at_s: float
    fsid: str = "lustre"
    session_id: str | None = None
    session_epoch: int | None = None
    recovery_generation: int | None = None


@dataclass(frozen=True)
class RevalidateClient:
    client_id: str
    at_s: float
    fsid: str = "lustre"
    session_id: str | None = None
    session_epoch: int | None = None


@dataclass(frozen=True)
class LockEvent:
    request_id: str
    client_id: str
    at_s: float
    fid: str
    fsid: str = "lustre"
    kind: ResourceKind | str = ResourceKind.FILE_DATA
    rng: Range | None = None
    mode: LockMode | str = LockMode.EXCLUSIVE
    session_id: str | None = None
    lock_handle: str | None = None
    recovery_generation: int | None = None
    inode_version: int | None = None
    directory_version: int | None = None
    replay: bool = False
    original_request_id: str | None = None


@dataclass(frozen=True)
class ReleaseLockEvent:
    lock_handle: str
    client_id: str
    at_s: float
    fsid: str = "lustre"
    session_id: str | None = None
    recovery_generation: int | None = None


@dataclass(frozen=True)
class WritebackEvent:
    writeback_id: str
    client_id: str
    at_s: float
    fid: str
    pages: list[PageWrite]
    fsid: str = "lustre"
    session_id: str | None = None
    lock_handle: str = ""
    recovery_generation: int | None = None
    expected_inode_version: int | None = None
    request_id: str = ""
    replay: bool = False


@dataclass(frozen=True)
class AckWritebackEvent:
    writeback_id: str
    at_s: float
    durable: bool = True


@dataclass(frozen=True)
class DirectoryMutationEvent:
    mutation_id: str
    client_id: str
    at_s: float
    dir_fid: str
    name: str
    operation: MutationOperation | str = MutationOperation.CREATE
    fsid: str = "lustre"
    session_id: str | None = None
    directory_lock_handle: str = ""
    data_lock_handle: str | None = None
    recovery_generation: int | None = None
    expected_dir_version: int | None = None
    expected_inode_version: int | None = None
    target_name: str | None = None
    target_fid: str | None = None


@dataclass(frozen=True)
class CompleteRecovery:
    at_s: float
    fsid: str = "lustre"
