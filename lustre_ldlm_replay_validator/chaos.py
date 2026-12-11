"""Deterministic seeded interleavings for recovery replay invariants."""

from __future__ import annotations

import random
from typing import Any

from .coordinator import LustreReplayValidator
from .models import (
    AckWritebackEvent,
    CompleteRecovery,
    ConnectClient,
    DirectoryMutationEvent,
    EvictClient,
    Failover,
    LockEvent,
    PageWrite,
    Range,
    ReleaseLockEvent,
    ResourceLimits,
    RevalidateClient,
    WritebackEvent,
)


def run_chaos_case(seed: int) -> dict[str, Any]:
    rng = random.Random(seed * 7919 + 17)
    limits = ResourceLimits(
        max_sessions=16,
        max_locks=64,
        max_replay_requests=256,
        max_writebacks=256,
        max_dirty_pages=256,
        max_directory_mutations=64,
        max_total_accounted_bytes=32 * 1024 * 1024,
    )
    validator = LustreReplayValidator(limits)
    fsid = f"fs-{seed % 4}"
    fid = f"file-{seed % 7}"
    dir_fid = f"dir-{seed % 5}"
    extent = rng.choice([
        Range(0, 4096),
        Range(4096, 8192),
        Range(0, 8192),
    ])
    t = 0.0

    def advance() -> float:
        nonlocal t
        t += rng.choice([0.05, 0.1, 0.15, 0.2])
        return t

    old_session = f"sess-a-{seed}-old"
    validator.connect_client(ConnectClient("client-a", advance(), fsid, session_id=old_session))
    a_data_lock = validator.acquire_lock(LockEvent(
        f"chaos-a-data-{seed}", "client-a", advance(), fid, fsid=fsid,
        kind="file_data", rng=extent, session_id=old_session,
        recovery_generation=1, inode_version=1,
    ))
    a_dir_lock = validator.acquire_lock(LockEvent(
        f"chaos-a-dir-{seed}", "client-a", advance(), dir_fid, fsid=fsid,
        kind="directory", session_id=old_session, recovery_generation=1, directory_version=1,
    ))
    if not a_data_lock.accepted or not a_dir_lock.accepted:
        raise AssertionError(f"seed {seed}: initial A locks failed: {a_data_lock.code} {a_dir_lock.code}")
    a_data_handle = a_data_lock.data["lock_handle"]
    a_dir_handle = a_dir_lock.data["lock_handle"]

    first_offset = rng.randint(extent.start, extent.end - 32)
    first_page = PageWrite(f"page-a-{seed}", first_offset, bytes([seed % 256]) * 32, dirty_version=1)
    a_first_write = validator.submit_writeback(WritebackEvent(
        f"wb-a-{seed}-0", "client-a", advance(), fid, [first_page], fsid=fsid,
        session_id=old_session, lock_handle=a_data_handle,
        recovery_generation=1, expected_inode_version=1,
    ))
    if not a_first_write.accepted:
        raise AssertionError(f"seed {seed}: initial A write failed: {a_first_write.code}")
    validator.ack_writeback(AckWritebackEvent(f"wb-a-{seed}-0", advance()))

    fail_at = advance()
    failover = validator.failover(Failover(fail_at, fsid, new_generation=2))
    if not failover.accepted:
        raise AssertionError(f"seed {seed}: failover failed")
    validator.evict_client(EvictClient("client-a", advance(), fsid, session_id=old_session))

    stale_attempts = 0
    stale_lock = validator.acquire_lock(LockEvent(
        f"chaos-stale-lock-{seed}", "client-a", advance(), fid, fsid=fsid,
        kind="file_data", rng=extent, session_id=old_session,
        lock_handle=a_data_handle, recovery_generation=1, inode_version=1, replay=True,
    ))
    stale_attempts += 1 if not stale_lock.accepted else 0

    stale_write_id = f"wb-a-stale-{seed}"
    stale_page = PageWrite(f"page-a-stale-{seed}", first_offset, b"OLD" + bytes([seed % 256]) * 29, dirty_version=2)
    for attempt in range(2):
        stale_write = validator.submit_writeback(WritebackEvent(
            stale_write_id, "client-a", advance(), fid, [stale_page], fsid=fsid,
            session_id=old_session, lock_handle=a_data_handle,
            recovery_generation=1, expected_inode_version=1, replay=True,
        ))
        stale_attempts += 1 if not stale_write.accepted else 0

    stale_dir = validator.submit_directory_mutation(DirectoryMutationEvent(
        f"dir-a-stale-{seed}", "client-a", advance(), dir_fid, f"old-{seed}.txt",
        operation="create", fsid=fsid, session_id=old_session,
        directory_lock_handle=a_dir_handle, data_lock_handle=a_data_handle,
        recovery_generation=1, expected_dir_version=1, target_fid="old",
    ))
    stale_attempts += 1 if not stale_dir.accepted else 0

    b_session = f"sess-b-{seed}-new"
    validator.connect_client(ConnectClient("client-b", advance(), fsid, session_id=b_session))
    current_inode = validator.domains[fsid].inode_versions[fid]
    current_dir = validator.domains[fsid].directory_versions[dir_fid]
    b_data_lock = validator.acquire_lock(LockEvent(
        f"chaos-b-data-{seed}", "client-b", advance(), fid, fsid=fsid,
        kind="file_data", rng=extent, session_id=b_session,
        recovery_generation=2, inode_version=current_inode,
    ))
    b_dir_lock = validator.acquire_lock(LockEvent(
        f"chaos-b-dir-{seed}", "client-b", advance(), dir_fid, fsid=fsid,
        kind="directory", session_id=b_session, recovery_generation=2,
        directory_version=current_dir,
    ))
    if not b_data_lock.accepted or not b_dir_lock.accepted:
        raise AssertionError(f"seed {seed}: B locks failed: {b_data_lock.code} {b_dir_lock.code}")
    b_data_handle = b_data_lock.data["lock_handle"]
    b_dir_handle = b_dir_lock.data["lock_handle"]

    b_mutation = validator.submit_directory_mutation(DirectoryMutationEvent(
        f"dir-b-{seed}", "client-b", advance(), dir_fid, f"new-{seed}.txt",
        operation="create", fsid=fsid, session_id=b_session,
        directory_lock_handle=b_dir_handle, data_lock_handle=b_data_handle,
        recovery_generation=2, expected_dir_version=current_dir, target_fid=fid,
    ))
    if not b_mutation.accepted:
        raise AssertionError(f"seed {seed}: B directory mutation failed: {b_mutation.code}")

    b_offset = rng.randint(extent.start, extent.end - 32)
    b_page = PageWrite(f"page-b-{seed}", b_offset, b"B" + bytes([seed % 256]) * 31, dirty_version=1)
    b_write = validator.submit_writeback(WritebackEvent(
        f"wb-b-{seed}", "client-b", advance(), fid, [b_page], fsid=fsid,
        session_id=b_session, lock_handle=b_data_handle,
        recovery_generation=2, expected_inode_version=current_inode,
    ))
    if not b_write.accepted:
        raise AssertionError(f"seed {seed}: B write failed: {b_write.code}")
    b_duplicate = validator.submit_writeback(WritebackEvent(
        f"wb-b-{seed}", "client-b", advance(), fid, [b_page], fsid=fsid,
        session_id=b_session, lock_handle=b_data_handle,
        recovery_generation=2, expected_inode_version=current_inode, replay=True,
    ))
    if not b_duplicate.duplicate:
        raise AssertionError(f"seed {seed}: duplicate B writeback was not idempotent")
    validator.ack_writeback(AckWritebackEvent(f"wb-b-{seed}", advance()))

    complete_at = fail_at + rng.uniform(0.5, 4.5)
    if complete_at < t:
        complete_at = t + 0.01
    complete = validator.complete_recovery(CompleteRecovery(complete_at, fsid))
    if not complete.accepted:
        raise AssertionError(f"seed {seed}: recovery deadline failed: {complete.code} {complete.data}")
    t = complete_at

    branch = "new-owner-held"
    a_reval_handle = None
    a_reval_dir_handle = None
    if rng.random() < 0.5:
        validator.release_lock(ReleaseLockEvent(
            b_data_handle, "client-b", advance(), fsid, session_id=b_session,
        ))
        validator.release_lock(ReleaseLockEvent(
            b_dir_handle, "client-b", advance(), fsid, session_id=b_session,
        ))
        branch = "revalidated-owner"
        reval_session = f"sess-a-{seed}-revalidated"
        validator.revalidate_client(RevalidateClient(
            "client-a", advance(), fsid, session_id=reval_session, session_epoch=2,
        ))
        next_inode = validator.domains[fsid].inode_versions[fid]
        next_dir = validator.domains[fsid].directory_versions[dir_fid]
        a_new_data = validator.acquire_lock(LockEvent(
            f"chaos-a-reval-data-{seed}", "client-a", advance(), fid, fsid=fsid,
            kind="file_data", rng=extent, session_id=reval_session,
            recovery_generation=2, inode_version=next_inode,
        ))
        a_new_dir = validator.acquire_lock(LockEvent(
            f"chaos-a-reval-dir-{seed}", "client-a", advance(), dir_fid, fsid=fsid,
            kind="directory", session_id=reval_session, recovery_generation=2,
            directory_version=next_dir,
        ))
        if not a_new_data.accepted or not a_new_dir.accepted:
            raise AssertionError(f"seed {seed}: revalidation locks failed")
        a_reval_handle = a_new_data.data["lock_handle"]
        a_reval_dir_handle = a_new_dir.data["lock_handle"]
        reval_page = PageWrite(
            f"page-a-reval-{seed}", rng.randint(extent.start, extent.end - 32),
            b"R" + bytes([seed % 256]) * 31, dirty_version=3,
        )
        a_reval_write = validator.submit_writeback(WritebackEvent(
            f"wb-a-reval-{seed}", "client-a", advance(), fid, [reval_page], fsid=fsid,
            session_id=reval_session, lock_handle=a_reval_handle,
            recovery_generation=2, expected_inode_version=next_inode,
        ))
        if not a_reval_write.accepted:
            raise AssertionError(f"seed {seed}: revalidated A write failed: {a_reval_write.code}")
        validator.ack_writeback(AckWritebackEvent(f"wb-a-reval-{seed}", advance()))
        validator.release_lock(ReleaseLockEvent(
            a_reval_handle, "client-a", advance(), fsid, session_id=reval_session,
        ))
        validator.release_lock(ReleaseLockEvent(
            a_reval_dir_handle, "client-a", advance(), fsid, session_id=reval_session,
        ))
    else:
        validator.release_lock(ReleaseLockEvent(
            b_data_handle, "client-b", advance(), fsid, session_id=b_session,
        ))
        validator.release_lock(ReleaseLockEvent(
            b_dir_handle, "client-b", advance(), fsid, session_id=b_session,
        ))

    errors = validator.assert_invariants()
    usage = validator.usage()
    return {
        "seed": seed,
        "ok": not errors and usage.within_limits() and usage.active_locks == 0 and usage.dirty_pages == 0,
        "branch": branch,
        "stale_rejected": stale_attempts,
        "critical_violations": len(errors),
        "errors": errors,
        "recovery_duration_s": complete.data["duration_s"],
        "violation_counts": dict(validator.violation_counts),
        "usage": usage.as_dict(),
    }


def run_chaos_suite(case_count: int = 32, seed: int = 81432) -> dict[str, Any]:
    results = [run_chaos_case(seed + index) for index in range(case_count)]
    passed = sum(1 for result in results if result["ok"])
    return {
        "ok": passed == case_count,
        "case_count": case_count,
        "passed_cases": passed,
        "seed": seed,
        "results": results,
    }
