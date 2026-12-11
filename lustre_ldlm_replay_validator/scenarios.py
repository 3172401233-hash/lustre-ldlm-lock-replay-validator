"""Deterministic scenarios and acceptance checks for Lustre replay safety."""

from __future__ import annotations

from typing import Any

from .coordinator import LustreReplayValidator
from .legacy import (
    DIR_FID,
    EXTENT,
    FILE_FID,
    INCIDENT_FSID,
    NEW_PAYLOAD,
    OLD_PAYLOAD,
    OTHER_PAYLOAD,
    UNAVAILABLE_FSID,
    run_legacy_incident,
)
from .models import (
    AckWritebackEvent,
    CompleteRecovery,
    ConnectClient,
    DirectoryMutationEvent,
    EvictClient,
    Failover,
    LockEvent,
    LockMode,
    LockStatus,
    PageWrite,
    Range,
    ReleaseLockEvent,
    RecoveryPhase,
    ResourceLimits,
    RevalidateClient,
    WritebackEvent,
)


def check(check_id: str, title: str, passed: bool, detail: str,
          evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "passed": bool(passed),
        "detail": detail,
        "evidence": evidence or {},
    }


def _all_passed(checks: list[dict[str, Any]]) -> bool:
    return all(item["passed"] for item in checks)


def run_primary_scenario() -> dict[str, Any]:
    """Run the reported interleaving against the safe coordinator and legacy control."""
    limits = ResourceLimits()
    validator = LustreReplayValidator(limits)
    checks: list[dict[str, Any]] = []

    connect_a = validator.connect_client(
        ConnectClient(client_id="client-a", at_s=1.0, fsid=INCIDENT_FSID, session_id="sess-a-old")
    )
    checks.append(check(
        "a-connect", "旧客户端 A 初始会话建立", connect_a.accepted,
        connect_a.code, {"session_id": "sess-a-old"},
    ))

    a_data = validator.acquire_lock(LockEvent(
        request_id="lock-a-data-1", client_id="client-a", at_s=2.0, fid=FILE_FID,
        fsid=INCIDENT_FSID, kind="file_data", rng=EXTENT, mode=LockMode.EXCLUSIVE,
        session_id="sess-a-old", recovery_generation=1, inode_version=9,
    ))
    a_dir = validator.acquire_lock(LockEvent(
        request_id="lock-a-dir-1", client_id="client-a", at_s=2.2, fid=DIR_FID,
        fsid=INCIDENT_FSID, kind="directory", mode=LockMode.EXCLUSIVE,
        session_id="sess-a-old", recovery_generation=1, directory_version=4,
    ))
    checks.append(check(
        "a-old-locks", "A 在旧恢复代次持有文件范围锁和目录锁",
        a_data.accepted and a_dir.accepted,
        f"data={a_data.code}; directory={a_dir.code}",
        {"data_handle": a_data.data.get("lock_handle"), "dir_handle": a_dir.data.get("lock_handle")},
    ))
    a_data_handle = a_data.data["lock_handle"]
    a_dir_handle = a_dir.data["lock_handle"]

    failover = validator.failover(Failover(at_s=100.0, fsid=INCIDENT_FSID, new_generation=2))
    old_data_status = validator.locks[a_data_handle].status
    checks.append(check(
        "failover-generation", "新主恢复代次递增并退役旧句柄",
        failover.accepted and failover.data["generation"] == 2
        and old_data_status == LockStatus.RETIRED,
        f"generation={failover.data.get('generation')}; old_status={old_data_status.value}",
        failover.data,
    ))

    other_connect = validator.connect_client(ConnectClient(
        client_id="client-c", at_s=100.05, fsid=UNAVAILABLE_FSID, session_id="sess-c-other"
    ))
    other_lock = validator.acquire_lock(LockEvent(
        request_id="lock-c-other", client_id="client-c", at_s=100.1, fid="fid:other",
        fsid=UNAVAILABLE_FSID, kind="file_data", rng=Range(0, 256),
        session_id="sess-c-other", recovery_generation=1, inode_version=1,
    ))
    other_write = validator.submit_writeback(WritebackEvent(
        writeback_id="wb-c-other", client_id="client-c", at_s=100.15, fid="fid:other",
        pages=[PageWrite("page-c-0", 0, OTHER_PAYLOAD)], fsid=UNAVAILABLE_FSID,
        session_id="sess-c-other", lock_handle=other_lock.data["lock_handle"],
        recovery_generation=1, expected_inode_version=1,
    ))
    other_ack = validator.ack_writeback(AckWritebackEvent("wb-c-other", 100.2))
    other_release = validator.release_lock(ReleaseLockEvent(
        other_lock.data["lock_handle"], "client-c", 100.25, fsid=UNAVAILABLE_FSID,
        session_id="sess-c-other",
    ))
    other_bytes = validator.oracle.file_bytes(UNAVAILABLE_FSID, "fid:other")
    checks.append(check(
        "unaffected-fs", "故障恢复期间未受影响文件系统继续访问",
        all(item.accepted for item in (other_connect, other_lock, other_write, other_ack, other_release))
        and other_bytes == OTHER_PAYLOAD,
        f"write={other_write.code}; bytes={len(other_bytes)}",
        {"fsid": UNAVAILABLE_FSID, "payload_prefix": other_bytes[:24].decode("utf-8", "replace")},
    ))

    evict_a = validator.evict_client(EvictClient(
        client_id="client-a", at_s=100.3, fsid=INCIDENT_FSID, session_id="sess-a-old"
    ))
    checks.append(check(
        "evict-a", "旧客户端 A 被驱逐", evict_a.accepted, evict_a.code, evict_a.data,
    ))

    b_connect = validator.connect_client(ConnectClient(
        client_id="client-b", at_s=101.0, fsid=INCIDENT_FSID, session_id="sess-b-new"
    ))
    b_data = validator.acquire_lock(LockEvent(
        request_id="lock-b-data-2", client_id="client-b", at_s=101.1, fid=FILE_FID,
        fsid=INCIDENT_FSID, kind="file_data", rng=EXTENT, mode=LockMode.EXCLUSIVE,
        session_id="sess-b-new", recovery_generation=2, inode_version=10,
    ))
    b_dir = validator.acquire_lock(LockEvent(
        request_id="lock-b-dir-2", client_id="client-b", at_s=101.2, fid=DIR_FID,
        fsid=INCIDENT_FSID, kind="directory", mode=LockMode.EXCLUSIVE,
        session_id="sess-b-new", recovery_generation=2, directory_version=5,
    ))
    b_data_handle = b_data.data.get("lock_handle", "")
    b_dir_handle = b_dir.data.get("lock_handle", "")
    active_same_range = [
        lock for lock in validator.active_locks(INCIDENT_FSID)
        if lock.fid == FILE_FID and lock.kind.value == "file_data" and lock.rng is not None
        and EXTENT.overlaps(lock.rng)
    ]
    checks.append(check(
        "b-new-owner", "新客户端 B 在新代次取得同一文件区域",
        b_connect.accepted and b_data.accepted and b_dir.accepted
        and b_data_handle != a_data_handle and len(active_same_range) == 1
        and active_same_range[0].client_id == "client-b",
        f"data={b_data.code}; dir={b_dir.code}; active_range_owners={len(active_same_range)}",
        {"b_data_handle": b_data_handle, "b_dir_handle": b_dir_handle},
    ))

    b_dir_mutation = validator.submit_directory_mutation(DirectoryMutationEvent(
        mutation_id="dir-b-publish", client_id="client-b", at_s=102.0, dir_fid=DIR_FID,
        name="report.txt", operation="create", fsid=INCIDENT_FSID, session_id="sess-b-new",
        directory_lock_handle=b_dir_handle, data_lock_handle=b_data_handle,
        recovery_generation=2, expected_dir_version=5, expected_inode_version=10,
        target_fid=FILE_FID,
    ))
    checks.append(check(
        "b-directory-consistent", "B 的目录锁与数据锁同代次并发布目录项",
        b_dir_mutation.accepted, b_dir_mutation.code, b_dir_mutation.data,
    ))

    b_write = validator.submit_writeback(WritebackEvent(
        writeback_id="wb-b-new-owner", client_id="client-b", at_s=102.2, fid=FILE_FID,
        pages=[PageWrite("page-b-0", 0, NEW_PAYLOAD, dirty_version=1)],
        fsid=INCIDENT_FSID, session_id="sess-b-new", lock_handle=b_data_handle,
        recovery_generation=2, expected_inode_version=10,
    ))
    b_duplicate = validator.submit_writeback(WritebackEvent(
        writeback_id="wb-b-new-owner", client_id="client-b", at_s=102.3, fid=FILE_FID,
        pages=[PageWrite("page-b-0", 0, NEW_PAYLOAD, dirty_version=1)],
        fsid=INCIDENT_FSID, session_id="sess-b-new", lock_handle=b_data_handle,
        recovery_generation=2, expected_inode_version=10, replay=True,
    ))
    b_ack = validator.ack_writeback(AckWritebackEvent("wb-b-new-owner", 102.4))
    b_file_after_write = validator.oracle.file_bytes(INCIDENT_FSID, FILE_FID)
    checks.append(check(
        "b-write-once", "B 的新写回被接受，重复回放幂等且只生效一次",
        b_write.accepted and b_duplicate.accepted and b_duplicate.duplicate
        and b_ack.accepted and b_file_after_write.startswith(NEW_PAYLOAD[:32])
        and sum(
            1 for effect in validator.oracle.effect_log
            if effect.get("kind") == "writeback" and effect.get("id") == "wb-b-new-owner"
        ) == 1
        and "wb-b-new-owner" in validator.oracle.applied_writeback_ids
        and not validator.oracle.assert_safe(),
        f"write={b_write.code}; duplicate={b_duplicate.code} duplicate_flag={b_duplicate.duplicate}",
        {"new_inode_version": b_write.data.get("new_inode_version"), "digest": b_write.data.get("digest")},
    ))

    a_data_replay = validator.acquire_lock(LockEvent(
        request_id="lock-a-data-replay", client_id="client-a", at_s=102.5, fid=FILE_FID,
        fsid=INCIDENT_FSID, kind="file_data", rng=EXTENT, mode=LockMode.EXCLUSIVE,
        session_id="sess-a-old", lock_handle=a_data_handle, recovery_generation=1,
        inode_version=9, replay=True,
    ))
    a_dir_replay = validator.acquire_lock(LockEvent(
        request_id="lock-a-dir-replay", client_id="client-a", at_s=102.6, fid=DIR_FID,
        fsid=INCIDENT_FSID, kind="directory", session_id="sess-a-old",
        lock_handle=a_dir_handle, recovery_generation=1, directory_version=4, replay=True,
    ))
    a_wb_replay_1 = validator.submit_writeback(WritebackEvent(
        writeback_id="wb-a-stale-replay", client_id="client-a", at_s=103.0, fid=FILE_FID,
        pages=[PageWrite("page-a-0", 0, OLD_PAYLOAD, dirty_version=2)],
        fsid=INCIDENT_FSID, session_id="sess-a-old", lock_handle=a_data_handle,
        recovery_generation=1, expected_inode_version=9, replay=True,
    ))
    a_wb_replay_2 = validator.submit_writeback(WritebackEvent(
        writeback_id="wb-a-stale-replay", client_id="client-a", at_s=103.2, fid=FILE_FID,
        pages=[PageWrite("page-a-0", 0, OLD_PAYLOAD, dirty_version=2)],
        fsid=INCIDENT_FSID, session_id="sess-a-old", lock_handle=a_data_handle,
        recovery_generation=1, expected_inode_version=9, replay=True,
    ))
    a_dir_overwrite = validator.submit_directory_mutation(DirectoryMutationEvent(
        mutation_id="dir-a-old-overwrite", client_id="client-a", at_s=103.5, dir_fid=DIR_FID,
        name="report.txt", operation="create", fsid=INCIDENT_FSID, session_id="sess-a-old",
        directory_lock_handle=a_dir_handle, data_lock_handle=a_data_handle,
        recovery_generation=1, expected_dir_version=4, target_fid="fid:old-a",
    ))
    attack_file = validator.oracle.file_bytes(INCIDENT_FSID, FILE_FID)
    attack_directory = validator.oracle.directory_entries(INCIDENT_FSID, DIR_FID)
    stale_blocked = [a_data_replay, a_dir_replay, a_wb_replay_1, a_wb_replay_2, a_dir_overwrite]
    checks.append(check(
        "old-attack-blocked", "被驱逐 A 的旧锁、旧写回和目录覆盖全部拒绝",
        all(not item.accepted for item in stale_blocked)
        and attack_file.startswith(NEW_PAYLOAD[:32])
        and attack_directory.get("report.txt") == FILE_FID,
        "codes=" + ",".join(item.code for item in stale_blocked),
        {
            "codes": [item.code for item in stale_blocked],
            "file_prefix": attack_file[:32].decode("utf-8", "replace"),
            "directory": attack_directory,
        },
    ))

    mixed_bundle = validator.validate_lock_bundle(
        [b_dir_handle, a_data_handle], at_s=103.6, fsid=INCIDENT_FSID,
        expected_generation=2,
    )
    checks.append(check(
        "cross-generation-bundle", "目录锁与文件数据锁跨代次组合被拒绝",
        not mixed_bundle.accepted and mixed_bundle.code == "CROSS_GENERATION_LOCK_BUNDLE",
        mixed_bundle.code, mixed_bundle.evidence if hasattr(mixed_bundle, "evidence") else {},
    ))

    recovery_complete = validator.complete_recovery(CompleteRecovery(at_s=104.0, fsid=INCIDENT_FSID))
    checks.append(check(
        "recovery-deadline", "主场景恢复逻辑耗时 4.0 秒，不超过 5 秒",
        recovery_complete.accepted
        and recovery_complete.data["duration_s"] <= ResourceLimits().recovery_deadline_s,
        f"duration={recovery_complete.data.get('duration_s')}s",
        recovery_complete.data,
    ))

    b_data_release = validator.release_lock(ReleaseLockEvent(
        b_data_handle, "client-b", 104.1, fsid=INCIDENT_FSID, session_id="sess-b-new"
    ))
    b_dir_release = validator.release_lock(ReleaseLockEvent(
        b_dir_handle, "client-b", 104.2, fsid=INCIDENT_FSID, session_id="sess-b-new"
    ))

    a_revalidate = validator.revalidate_client(RevalidateClient(
        client_id="client-a", at_s=104.5, fsid=INCIDENT_FSID,
        session_id="sess-a-revalidated", session_epoch=2,
    ))
    current_inode_version = validator.domains[INCIDENT_FSID].inode_versions[FILE_FID]
    current_dir_version = validator.domains[INCIDENT_FSID].directory_versions[DIR_FID]
    a_new_data = validator.acquire_lock(LockEvent(
        request_id="lock-a-revalidated-data", client_id="client-a", at_s=104.6, fid=FILE_FID,
        fsid=INCIDENT_FSID, kind="file_data", rng=EXTENT, mode=LockMode.EXCLUSIVE,
        session_id="sess-a-revalidated", recovery_generation=2,
        inode_version=current_inode_version,
    ))
    a_new_dir = validator.acquire_lock(LockEvent(
        request_id="lock-a-revalidated-dir", client_id="client-a", at_s=104.7, fid=DIR_FID,
        fsid=INCIDENT_FSID, kind="directory", session_id="sess-a-revalidated",
        recovery_generation=2, directory_version=current_dir_version,
    ))
    revalidated_payload = b"A-REVALIDATED-NEW-CACHE-PAYLOAD-AAAAAAAAAAAAAAAAAAAAAAAA"
    a_new_write = validator.submit_writeback(WritebackEvent(
        writeback_id="wb-a-revalidated", client_id="client-a", at_s=104.8, fid=FILE_FID,
        pages=[PageWrite("page-a-reval", 0, revalidated_payload, dirty_version=3)],
        fsid=INCIDENT_FSID, session_id="sess-a-revalidated",
        lock_handle=a_new_data.data["lock_handle"], recovery_generation=2,
        expected_inode_version=current_inode_version,
    ))
    a_new_ack = validator.ack_writeback(AckWritebackEvent("wb-a-revalidated", 104.9))
    a_new_data_release = validator.release_lock(ReleaseLockEvent(
        a_new_data.data["lock_handle"], "client-a", 105.0, fsid=INCIDENT_FSID,
        session_id="sess-a-revalidated",
    ))
    a_new_dir_release = validator.release_lock(ReleaseLockEvent(
        a_new_dir.data["lock_handle"], "client-a", 105.1, fsid=INCIDENT_FSID,
        session_id="sess-a-revalidated",
    ))
    checks.append(check(
        "revalidation-path", "失败 A 重新验证后用新会话/新句柄和新版本恢复权限",
        all(item.accepted for item in (
            a_revalidate, a_new_data, a_new_dir, a_new_write, a_new_ack,
            a_new_data_release, a_new_dir_release,
        ))
        and a_new_data.data["lock_handle"] != a_data_handle
        and validator.oracle.file_bytes(INCIDENT_FSID, FILE_FID).startswith(revalidated_payload[:32]),
        f"revalidate={a_revalidate.code}; write={a_new_write.code}; new_version={a_new_write.data.get('new_inode_version')}",
        {"current_versions_after_revalidation": a_revalidate.data},
    ))

    invariant_errors = validator.assert_invariants()
    usage = validator.usage()
    checks.append(check(
        "final-invariants", "无重复所有者、无 oracle 冲突、无未阻断违规和资源超限",
        not invariant_errors and usage.within_limits(),
        f"errors={invariant_errors}; active_locks={usage.active_locks}; dirty_pages={usage.dirty_pages}",
        {"errors": invariant_errors, "usage": usage.as_dict()},
    ))
    checks.append(check(
        "no-lock-leak", "所有当前锁和脏页记录在场景结束时清零",
        usage.active_locks == 0 and usage.dirty_pages == 0,
        f"active_locks={usage.active_locks}; dirty_pages={usage.dirty_pages}",
        usage.as_dict(),
    ))
    checks.append(check(
        "oracle-clean", "独立效果预言机未发现重复或冲突生效",
        not validator.oracle.assert_safe(),
        f"oracle_violations={[item.code for item in validator.oracle.assert_safe()]}",
        validator.oracle.snapshot(),
    ))

    legacy = run_legacy_incident()
    checks.append(check(
        "legacy-negative-control", "旧的范围-only 实现复现双所有者、覆盖、重复回放和跨代目录锁",
        legacy.unsafe,
        f"unsafe={legacy.unsafe}; codes={','.join(legacy.violation_codes)}",
        legacy.as_dict(),
    ))

    summary = {
        "recovery_duration_s": recovery_complete.data["duration_s"],
        "recovery_limit_s": limits.recovery_deadline_s,
        "attack_codes": [item.code for item in stale_blocked],
        "violation_counts": dict(validator.violation_counts),
        "usage": usage.as_dict(),
        "legacy": legacy.as_dict(),
        "final_directory": validator.oracle.directory_entries(INCIDENT_FSID, DIR_FID),
        "unaffected_file_ok": other_bytes == OTHER_PAYLOAD,
    }
    return {
        "ok": _all_passed(checks),
        "checks": checks,
        "summary": summary,
        "validator": validator,
    }


def run_consistent_replay_scenario() -> dict[str, Any]:
    """A surviving client replays lock + dirty pages with matching versions once."""
    validator = LustreReplayValidator(ResourceLimits())
    checks: list[dict[str, Any]] = []
    fsid = "consistent-fs"
    fid = "fid:consistent-file"
    dir_fid = "fid:consistent-dir"
    extent = Range(0, 8192)

    validator.connect_client(ConnectClient("client-c", 1.0, fsid, session_id="sess-c-old"))
    old_data = validator.acquire_lock(LockEvent(
        "lock-c-data-1", "client-c", 2.0, fid, fsid=fsid, kind="file_data", rng=extent,
        session_id="sess-c-old", recovery_generation=1, inode_version=7,
    ))
    old_dir = validator.acquire_lock(LockEvent(
        "lock-c-dir-1", "client-c", 2.1, dir_fid, fsid=fsid, kind="directory",
        session_id="sess-c-old", recovery_generation=1, directory_version=3,
    ))
    page0 = PageWrite("page-c-0", 0, b"C-PAGE-ZERO-" + b"0" * 48, dirty_version=1)
    page1 = PageWrite("page-c-1", 4096, b"C-PAGE-ONE-" + b"1" * 50, dirty_version=1)
    dirty_write = validator.submit_writeback(WritebackEvent(
        "wb-c-dirty-1", "client-c", 3.0, fid, [page0, page1], fsid=fsid,
        session_id="sess-c-old", lock_handle=old_data.data["lock_handle"],
        recovery_generation=1, expected_inode_version=7,
    ))
    checks.append(check(
        "consistent-dirty-before-failover", "故障前未确认脏页进入幂等写回记录",
        old_data.accepted and old_dir.accepted and dirty_write.accepted,
        dirty_write.code, {"new_version": dirty_write.data.get("new_inode_version")},
    ))

    validator.failover(Failover(100.0, fsid, new_generation=2))
    current_inode = validator.domains[fsid].inode_versions[fid]
    current_dir = validator.domains[fsid].directory_versions[dir_fid]
    validator.connect_client(ConnectClient("client-c", 101.0, fsid, session_id="sess-c-new"))
    replayed_data = validator.acquire_lock(LockEvent(
        "lock-c-data-replay", "client-c", 101.1, fid, fsid=fsid, kind="file_data", rng=extent,
        session_id="sess-c-new", lock_handle=old_data.data["lock_handle"],
        recovery_generation=2, inode_version=current_inode, replay=True,
    ))
    replayed_dir = validator.acquire_lock(LockEvent(
        "lock-c-dir-replay", "client-c", 101.2, dir_fid, fsid=fsid, kind="directory",
        session_id="sess-c-new", lock_handle=old_dir.data["lock_handle"],
        recovery_generation=2, directory_version=current_dir, replay=True,
    ))
    replay_write_1 = validator.submit_writeback(WritebackEvent(
        "wb-c-dirty-1", "client-c", 102.0, fid, [page0, page1], fsid=fsid,
        session_id="sess-c-new", lock_handle=replayed_data.data["lock_handle"],
        recovery_generation=2, expected_inode_version=current_inode, replay=True,
    ))
    replay_write_2 = validator.submit_writeback(WritebackEvent(
        "wb-c-dirty-1", "client-c", 102.1, fid, [page0, page1], fsid=fsid,
        session_id="sess-c-new", lock_handle=replayed_data.data["lock_handle"],
        recovery_generation=2, expected_inode_version=current_inode, replay=True,
    ))
    ack = validator.ack_writeback(AckWritebackEvent("wb-c-dirty-1", 102.2))
    complete = validator.complete_recovery(CompleteRecovery(104.0, fsid))
    data_release = validator.release_lock(ReleaseLockEvent(
        replayed_data.data["lock_handle"], "client-c", 104.2, fsid=fsid,
        session_id="sess-c-new",
    ))
    dir_release = validator.release_lock(ReleaseLockEvent(
        replayed_dir.data["lock_handle"], "client-c", 104.3, fsid=fsid,
        session_id="sess-c-new",
    ))

    image = validator.oracle.file_bytes(fsid, fid)
    page0_ok = image[0 : len(page0.data)] == page0.data
    page1_ok = image[4096 : 4096 + len(page1.data)] == page1.data
    checks.append(check(
        "consistent-lock-page-binding", "重放锁句柄、代次和版本与脏页一致并换发新句柄",
        replayed_data.accepted and replayed_dir.accepted
        and replayed_data.data["lock_handle"] != old_data.data["lock_handle"]
        and current_inode == 9 and current_dir == 4,
        f"old={old_data.data['lock_handle']} new={replayed_data.data.get('lock_handle')}",
        {"current_inode": current_inode, "current_dir": current_dir},
    ))
    checks.append(check(
        "consistent-write-once", "同一未完成写回的多次重放只产生一次效果",
        replay_write_1.duplicate and replay_write_2.duplicate
        and len(validator.oracle.applied_writeback_ids) == 1 and page0_ok and page1_ok
        and ack.accepted,
        f"replay1={replay_write_1.code}; replay2={replay_write_2.code}; oracle_ids={len(validator.oracle.applied_writeback_ids)}",
        {"page0_ok": page0_ok, "page1_ok": page1_ok, "image_size": len(image)},
    ))
    errors = validator.assert_invariants()
    usage = validator.usage()
    checks.append(check(
        "consistent-cleanup", "确认后脏页退役、新锁释放且无不变量错误",
        data_release.accepted and dir_release.accepted and not errors
        and usage.active_locks == 0 and usage.dirty_pages == 0
        and not validator.oracle.assert_safe(),
        f"errors={errors}; active_locks={usage.active_locks}; dirty_pages={usage.dirty_pages}",
        {"errors": errors, "usage": usage.as_dict(), "complete_duration": complete.data.get("duration_s")},
    ))
    return {"ok": _all_passed(checks), "checks": checks, "validator": validator}


def run_boundary_checks() -> dict[str, Any]:
    """Exercise hard caps, deadline detection and filesystem isolation."""
    from .bounded import BoundedRegistry
    from .errors import LimitExceeded

    checks: list[dict[str, Any]] = []

    registry = BoundedRegistry[str, int](2)
    registry.add("a", 1)
    registry.add("b", 2)
    count_cap_raised = False
    try:
        registry.add("c", 3)
    except LimitExceeded:
        count_cap_raised = True
    registry.remove("a")
    registry.add("c", 3)
    checks.append(check(
        "bounded-count-cap", "活协议映射达到条目上限后拒绝新增，删除后可复用",
        count_cap_raised and len(registry) == 2,
        f"raised={count_cap_raised}; size={len(registry)}",
        registry.usage(),
    ))

    byte_registry = BoundedRegistry[str, bytes](10, max_bytes=20, record_overhead=0)
    byte_registry.add("a", b"x" * 10, size_bytes=10)
    byte_cap_raised = False
    try:
        byte_registry.add("b", b"y" * 11, size_bytes=11)
    except LimitExceeded:
        byte_cap_raised = True
    checks.append(check(
        "bounded-byte-cap", "锁、重放、脏页和会话的字节预算是硬上限",
        byte_cap_raised and byte_registry.used_bytes == 10,
        f"raised={byte_cap_raised}; used={byte_registry.used_bytes}",
        byte_registry.usage(),
    ))

    session_limits = ResourceLimits(max_sessions=2, max_session_bytes=10_000_000)
    session_validator = LustreReplayValidator(session_limits)
    session_validator.connect_client(ConnectClient("a", 1.0, "fs", session_id="s1"))
    session_validator.connect_client(ConnectClient("b", 1.1, "fs", session_id="s2"))
    overflow_session = session_validator.connect_client(ConnectClient("c", 1.2, "fs", session_id="s3"))
    checks.append(check(
        "session-hard-limit", "客户端会话数量达到真实上限后失败关闭",
        not overflow_session.accepted and overflow_session.code == "RESOURCE_LIMIT"
        and len(session_validator.sessions) == 2,
        overflow_session.code, {"session_count": len(session_validator.sessions)},
    ))

    lock_limits = ResourceLimits(max_sessions=4, max_locks=1, max_replay_requests=4)
    lock_validator = LustreReplayValidator(lock_limits)
    lock_validator.connect_client(ConnectClient("a", 1.0, "fs", session_id="s1"))
    first_lock = lock_validator.acquire_lock(LockEvent(
        "l1", "a", 2.0, "f1", fsid="fs", rng=Range(0, 128), session_id="s1",
        recovery_generation=1, inode_version=1,
    ))
    second_lock = lock_validator.acquire_lock(LockEvent(
        "l2", "a", 2.1, "f2", fsid="fs", rng=Range(0, 128), session_id="s1",
        recovery_generation=1, inode_version=1,
    ))
    checks.append(check(
        "lock-hard-limit", "锁记录达到上限后新锁回滚并返回资源限制",
        first_lock.accepted and not second_lock.accepted
        and second_lock.code == "RESOURCE_LIMIT" and len(lock_validator.locks) == 1,
        second_lock.code, {"lock_count": len(lock_validator.locks)},
    ))

    page_limits = ResourceLimits(max_dirty_pages=10, max_dirty_page_bytes=1024)
    page_validator = LustreReplayValidator(page_limits)
    page_validator.connect_client(ConnectClient("a", 1.0, "fs", session_id="s1"))
    page_lock = page_validator.acquire_lock(LockEvent(
        "l1", "a", 2.0, "f1", fsid="fs", rng=Range(0, 100000), session_id="s1",
        recovery_generation=1, inode_version=1,
    ))
    page_one = page_validator.submit_writeback(WritebackEvent(
        "w1", "a", 3.0, "f1", [PageWrite("p1", 0, b"x" * 500)], fsid="fs",
        session_id="s1", lock_handle=page_lock.data["lock_handle"],
        recovery_generation=1, expected_inode_version=1,
    ))
    page_two = page_validator.submit_writeback(WritebackEvent(
        "w2", "a", 3.1, "f1", [PageWrite("p2", 4096, b"y" * 500)], fsid="fs",
        session_id="s1", lock_handle=page_lock.data["lock_handle"],
        recovery_generation=1, expected_inode_version=2,
    ))
    checks.append(check(
        "dirty-page-byte-limit", "脏页字节预算阻止超额写回且不产生部分生效",
        page_one.accepted and not page_two.accepted and page_two.code == "RESOURCE_LIMIT"
        and len(page_validator.dirty_pages) == 1,
        f"first={page_one.code}; second={page_two.code}",
        {"dirty_pages": len(page_validator.dirty_pages), "bytes": page_validator.dirty_pages.used_bytes},
    ))

    deadline_validator = LustreReplayValidator(ResourceLimits())
    deadline_validator.failover(Failover(0.0, "fs", new_generation=2))
    late_complete = deadline_validator.complete_recovery(CompleteRecovery(5.1, "fs"))
    deadline_detected = (
        not late_complete.accepted
        and late_complete.code == "RECOVERY_DEADLINE_EXCEEDED"
        and deadline_validator.domains["fs"].phase == RecoveryPhase.FAILED
    )
    checks.append(check(
        "recovery-deadline-detected", "超过 5 秒的恢复被标记为失败而非静默通过",
        deadline_detected, late_complete.code, late_complete.data,
    ))

    fast_validator = LustreReplayValidator(ResourceLimits())
    fast_validator.failover(Failover(0.0, "fs", new_generation=2))
    fast_complete = fast_validator.complete_recovery(CompleteRecovery(4.9, "fs"))
    checks.append(check(
        "recovery-deadline-margin", "4.9 秒恢复通过 5 秒门限",
        fast_complete.accepted and fast_complete.data["duration_s"] <= 5.0,
        fast_complete.code, fast_complete.data,
    ))

    isolation = LustreReplayValidator(ResourceLimits())
    isolation.connect_client(ConnectClient("a", 1.0, "fs-bad", session_id="old"))
    isolation.failover(Failover(10.0, "fs-bad", new_generation=2))
    isolation.evict_client(EvictClient("a", 10.1, "fs-bad", session_id="old"))
    stale = isolation.acquire_lock(LockEvent(
        "replay", "a", 10.2, "f", fsid="fs-bad", rng=Range(0, 64), session_id="old",
        recovery_generation=1,
    ))
    isolation.connect_client(ConnectClient("c", 10.2, "fs-good", session_id="good"))
    good_lock = isolation.acquire_lock(LockEvent(
        "good-lock", "c", 10.3, "good-f", fsid="fs-good", rng=Range(0, 64),
        session_id="good", recovery_generation=1, inode_version=1,
    ))
    good_write = isolation.submit_writeback(WritebackEvent(
        "good-wb", "c", 10.4, "good-f", [PageWrite("p", 0, b"OK")], fsid="fs-good",
        session_id="good", lock_handle=good_lock.data["lock_handle"],
        recovery_generation=1, expected_inode_version=1,
    ))
    checks.append(check(
        "filesystem-generation-isolation", "一个文件系统恢复/驱逐不阻断其他文件系统",
        not stale.accepted and good_lock.accepted and good_write.accepted
        and isolation.oracle.file_bytes("fs-good", "good-f") == b"OK",
        f"stale={stale.code}; good={good_write.code}",
        {"stale_code": stale.code, "good_file": isolation.oracle.file_bytes("fs-good", "good-f")},
    ))

    return {"passed": _all_passed(checks), "checks": checks}
