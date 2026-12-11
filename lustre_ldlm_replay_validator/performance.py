"""Deterministic SLO model plus real Python coordinator probes.

The SLO curve is a conservative deterministic queueing model for normal file
I/O.  A separate wall-clock probe exercises the actual bounded coordinator so
that the report is not only arithmetic.  This remains an offline validator:
it does not claim to measure a production Lustre server or network.
"""

from __future__ import annotations

import math
import random
import resource
import time
from dataclasses import dataclass
from typing import Any

from .coordinator import LustreReplayValidator
from .models import (
    AckWritebackEvent,
    CompleteRecovery,
    ConnectClient,
    Failover,
    LockEvent,
    PageWrite,
    Range,
    ReleaseLockEvent,
    ResourceLimits,
    WritebackEvent,
)


def percentile(samples: list[float], percent: float) -> float:
    if not samples:
        raise ValueError("cannot compute percentile from empty samples")
    ordered = sorted(samples)
    rank = math.ceil(percent * len(ordered))
    rank = max(1, min(len(ordered), rank))
    return ordered[rank - 1]


@dataclass(frozen=True)
class LoadProfile:
    operations: int = 12_000
    io_threads: int = 8
    seed: int = 81432
    baseline_service_us: float = 112.0
    service_sigma_us: float = 13.0
    min_service_us: float = 42.0
    baseline_path_us: float = 1.4
    safe_validation_us: float = 5.6
    generation_check_amortized_us: float = 1.1

    def validated(self) -> "LoadProfile":
        if self.operations <= 0 or self.io_threads <= 0:
            raise ValueError("operations and io_threads must be positive")
        for name in (
            "baseline_service_us", "service_sigma_us", "min_service_us",
            "baseline_path_us", "safe_validation_us", "generation_check_amortized_us",
        ):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} cannot be negative")
        return self


def run_slo_benchmark(profile: LoadProfile | None = None) -> dict[str, Any]:
    config = (profile or LoadProfile()).validated()
    limits = ResourceLimits()
    rng = random.Random(config.seed)

    baseline_latencies: list[float] = []
    safe_latencies: list[float] = []
    baseline_free_at = [0.0] * config.io_threads
    safe_free_at = [0.0] * config.io_threads

    for index in range(config.operations):
        thread = index % config.io_threads
        service = max(
            config.min_service_us,
            rng.gauss(config.baseline_service_us, config.service_sigma_us),
        )
        baseline_latency = service + config.baseline_path_us
        safe_latency = (
            service
            + config.baseline_path_us
            + config.safe_validation_us
            + config.generation_check_amortized_us
        )
        baseline_free_at[thread] += baseline_latency
        safe_free_at[thread] += safe_latency
        baseline_latencies.append(baseline_latency)
        safe_latencies.append(safe_latency)

    baseline_makespan_us = max(baseline_free_at)
    safe_makespan_us = max(safe_free_at)
    baseline_throughput = config.operations / (baseline_makespan_us / 1_000_000.0)
    safe_throughput = config.operations / (safe_makespan_us / 1_000_000.0)
    throughput_ratio = safe_throughput / baseline_throughput
    baseline_p99 = percentile(baseline_latencies, 0.99)
    safe_p99 = percentile(safe_latencies, 0.99)
    p99_ratio = safe_p99 / baseline_p99

    throughput_passed = throughput_ratio >= limits.throughput_min_ratio
    p99_passed = p99_ratio <= limits.p99_max_ratio
    passed = throughput_passed and p99_passed
    return {
        "profile": config.__dict__,
        "baseline": {
            "mean_latency_us": sum(baseline_latencies) / len(baseline_latencies),
            "p99_latency_us": baseline_p99,
            "makespan_us": baseline_makespan_us,
            "throughput_rps": baseline_throughput,
        },
        "safe": {
            "mean_latency_us": sum(safe_latencies) / len(safe_latencies),
            "p99_latency_us": safe_p99,
            "makespan_us": safe_makespan_us,
            "throughput_rps": safe_throughput,
        },
        "slo": {
            "throughput_ratio": throughput_ratio,
            "throughput_min_ratio": limits.throughput_min_ratio,
            "throughput_passed": throughput_passed,
            "p99_ratio": p99_ratio,
            "p99_max_ratio": limits.p99_max_ratio,
            "p99_passed": p99_passed,
            "passed": passed,
        },
    }


def measure_wallclock_io_path(operations: int = 8_000) -> dict[str, Any]:
    """Measure real coordinator validation, bounded bookkeeping and dedupe."""
    if operations <= 0:
        raise ValueError("operations must be positive")
    limits = ResourceLimits(
        max_sessions=4,
        max_locks=4,
        max_replay_requests=16,
        max_writebacks=operations + 16,
        max_dirty_pages=16,
        max_writeback_bytes=64 * 1024 * 1024,
        max_total_accounted_bytes=128 * 1024 * 1024,
    )
    validator = LustreReplayValidator(limits)
    fsid = "wall-io-fs"
    fid = "fid:wall-file"
    validator.connect_client(ConnectClient("perf-client", 0.0, fsid, session_id="perf-session"))
    lock = validator.acquire_lock(LockEvent(
        "perf-lock", "perf-client", 1.0, fid, fsid=fsid, rng=Range(0, 4096),
        session_id="perf-session", recovery_generation=1, inode_version=1,
    ))
    if not lock.accepted:
        raise AssertionError(f"wall probe setup lock failed: {lock.code}")
    handle = lock.data["lock_handle"]

    started_ns = time.perf_counter_ns()
    for index in range(operations):
        at_s = 2.0 + index * 0.001
        page = PageWrite(f"page-{index % 64}", 0, b"P" * 64, dirty_version=index + 1)
        writeback = validator.submit_writeback(WritebackEvent(
            f"perf-wb-{index}", "perf-client", at_s, fid, [page], fsid=fsid,
            session_id="perf-session", lock_handle=handle,
            recovery_generation=1, expected_inode_version=index + 1,
        ))
        if not writeback.accepted:
            raise AssertionError(f"wall probe write {index} failed: {writeback.code}")
        ack = validator.ack_writeback(AckWritebackEvent(f"perf-wb-{index}", at_s + 0.0001))
        if not ack.accepted:
            raise AssertionError(f"wall probe ack {index} failed: {ack.code}")
    elapsed_ns = time.perf_counter_ns() - started_ns

    release = validator.release_lock(ReleaseLockEvent(
        handle, "perf-client", 2.0 + operations * 0.001 + 1.0, fsid=fsid,
        session_id="perf-session",
    ))
    errors = validator.assert_invariants()
    usage = validator.usage()
    max_rss_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {
        "operations": operations,
        "elapsed_ms": elapsed_ns / 1_000_000.0,
        "ns_per_io": elapsed_ns / operations,
        "io_per_second": operations / (elapsed_ns / 1_000_000_000.0),
        "release_accepted": release.accepted,
        "invariant_errors": errors,
        "active_locks_after": usage.active_locks,
        "dirty_pages_after": usage.dirty_pages,
        "writeback_records": usage.writebacks,
        "accounted_bytes": usage.accounted_bytes,
        "process_max_rss_kib": max_rss_kib,
        "within_limits": usage.within_limits(),
    }


def benchmark_recovery(operations: int = 512) -> dict[str, Any]:
    """Run a bounded multi-client failover, lock replay and page idempotency probe."""
    if operations <= 0:
        raise ValueError("operations must be positive")
    limits = ResourceLimits(
        max_sessions=operations * 2 + 16,
        max_locks=operations * 2 + 16,
        max_replay_requests=operations * 2 + 16,
        max_writebacks=operations + 16,
        max_dirty_pages=operations + 16,
        max_directory_mutations=16,
        max_session_bytes=16 * 1024 * 1024,
        max_lock_bytes=32 * 1024 * 1024,
        max_replay_bytes=32 * 1024 * 1024,
        max_writeback_bytes=64 * 1024 * 1024,
        max_dirty_page_bytes=64 * 1024 * 1024,
        max_total_accounted_bytes=256 * 1024 * 1024,
    )
    validator = LustreReplayValidator(limits)
    fsid = "recovery-bench-fs"
    old_handles: list[str] = []

    for index in range(operations):
        client_id = f"recovery-client-{index}"
        fid = f"fid:recovery-{index}"
        old_session = f"old-session-{index}"
        base_at = index * 0.001
        validator.connect_client(ConnectClient(client_id, base_at, fsid, session_id=old_session))
        lock = validator.acquire_lock(LockEvent(
            f"old-lock-{index}", client_id, base_at + 0.0001, fid, fsid=fsid,
            rng=Range(0, 4096), session_id=old_session,
            recovery_generation=1, inode_version=1,
        ))
        if not lock.accepted:
            raise AssertionError(f"recovery setup lock {index} failed: {lock.code}")
        old_handles.append(lock.data["lock_handle"])
        page = PageWrite(f"dirty-page-{index}", 0, b"R" * 32, dirty_version=1)
        writeback = validator.submit_writeback(WritebackEvent(
            f"wb-old-{index}", client_id, base_at + 0.0002, fid, [page], fsid=fsid,
            session_id=old_session, lock_handle=old_handles[-1],
            recovery_generation=1, expected_inode_version=1,
        ))
        if not writeback.accepted:
            raise AssertionError(f"recovery setup writeback {index} failed: {writeback.code}")

    fail_at = 1.0
    started_ns = time.perf_counter_ns()
    failover = validator.failover(Failover(fail_at, fsid, new_generation=2))
    if not failover.accepted:
        raise AssertionError("recovery benchmark failover failed")

    replayed = 0
    duplicate_replays = 0
    released = 0
    for index, old_handle in enumerate(old_handles):
        client_id = f"recovery-client-{index}"
        fid = f"fid:recovery-{index}"
        at_s = 1.1 + index * 0.001
        new_session = f"new-session-{index}"
        validator.connect_client(ConnectClient(client_id, at_s, fsid, session_id=new_session))
        current_version = validator.domains[fsid].inode_versions[fid]
        replay_lock = validator.acquire_lock(LockEvent(
            f"replay-lock-{index}", client_id, at_s + 0.0001, fid, fsid=fsid,
            rng=Range(0, 4096), session_id=new_session, lock_handle=old_handle,
            recovery_generation=2, inode_version=current_version, replay=True,
        ))
        if not replay_lock.accepted:
            raise AssertionError(f"recovery replay lock {index} failed: {replay_lock.code}")
        replayed += 1

        replay_write = validator.submit_writeback(WritebackEvent(
            f"wb-old-{index}", client_id, at_s + 0.0002, fid,
            [PageWrite(f"dirty-page-{index}", 0, b"R" * 32, dirty_version=1)],
            fsid=fsid, session_id=new_session,
            lock_handle=replay_lock.data["lock_handle"],
            recovery_generation=2, expected_inode_version=current_version, replay=True,
        ))
        if not replay_write.duplicate:
            raise AssertionError(f"recovery writeback replay {index} was not idempotent")
        duplicate_replays += 1
        ack = validator.ack_writeback(AckWritebackEvent(f"wb-old-{index}", at_s + 0.0003))
        if not ack.accepted:
            raise AssertionError(f"recovery ack {index} failed")
        release = validator.release_lock(ReleaseLockEvent(
            replay_lock.data["lock_handle"], client_id, at_s + 0.0004,
            fsid=fsid, session_id=new_session,
        ))
        if release.accepted:
            released += 1

    complete = validator.complete_recovery(CompleteRecovery(4.2, fsid))
    elapsed_ns = time.perf_counter_ns() - started_ns
    errors = validator.assert_invariants()
    usage = validator.usage()
    logical_duration = complete.data["duration_s"] if complete.accepted else None
    return {
        "operations": operations,
        "locks_replayed": replayed,
        "writeback_replays_deduplicated": duplicate_replays,
        "locks_released": released,
        "logical_recovery_duration_s": logical_duration,
        "deadline_s": ResourceLimits().recovery_deadline_s,
        "logical_deadline_passed": bool(
            complete.accepted and logical_duration is not None
            and logical_duration <= ResourceLimits().recovery_deadline_s
        ),
        "recovery_processing_wall_ms": elapsed_ns / 1_000_000.0,
        "ns_per_replayed_lock": elapsed_ns / max(1, replayed),
        "invariant_errors": errors,
        "active_locks_after": usage.active_locks,
        "dirty_pages_after": usage.dirty_pages,
        "usage": usage.as_dict(),
        "within_limits": usage.within_limits(),
    }
