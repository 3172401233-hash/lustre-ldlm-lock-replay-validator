import unittest

from lustre_ldlm_replay_validator.coordinator import LustreReplayValidator
from lustre_ldlm_replay_validator.models import (
    ConnectClient,
    EvictClient,
    Failover,
    LockEvent,
    LockStatus,
    Range,
    ReleaseLockEvent,
    ResourceLimits,
)


class LockOwnershipTest(unittest.TestCase):
    def setUp(self):
        self.validator = LustreReplayValidator(ResourceLimits())
        self.validator.connect_client(ConnectClient("a", 1.0, "fs", session_id="s-a"))
        self.validator.connect_client(ConnectClient("b", 1.1, "fs", session_id="s-b"))

    def _lock(self, request_id, client, session, rng, generation=1, version=1, handle=None, at=2.0):
        return self.validator.acquire_lock(LockEvent(
            request_id=request_id, client_id=client, at_s=at, fid="file-1", fsid="fs",
            kind="file_data", rng=rng, session_id=session,
            lock_handle=handle, recovery_generation=generation, inode_version=version,
        ))

    def test_overlapping_exclusive_range_has_one_owner(self):
        first = self._lock("l-a", "a", "s-a", Range(0, 4096))
        self.assertTrue(first.accepted)
        second = self._lock("l-b", "b", "s-b", Range(1024, 5120), at=2.1)
        self.assertFalse(second.accepted)
        self.assertEqual(second.code, "LOCK_RANGE_CONFLICT")
        self.assertIn("LOCK_OWNER_OVERLAP", self.validator.violation_codes_list())

    def test_adjacent_and_non_overlapping_ranges_can_coexist(self):
        first = self._lock("l-a", "a", "s-a", Range(0, 4096))
        second = self._lock("l-b", "b", "s-b", Range(4096, 8192), at=2.1)
        self.assertTrue(first.accepted)
        self.assertTrue(second.accepted)
        self.assertEqual(len(self.validator.active_locks("fs")), 2)

    def test_release_allows_new_owner(self):
        first = self._lock("l-a", "a", "s-a", Range(0, 4096))
        handle = first.data["lock_handle"]
        released = self.validator.release_lock(ReleaseLockEvent(handle, "a", 3.0, fsid="fs", session_id="s-a"))
        self.assertTrue(released.accepted)
        second = self._lock("l-b", "b", "s-b", Range(0, 4096), at=3.1)
        self.assertTrue(second.accepted)
        self.assertEqual(
            [lock.client_id for lock in self.validator.active_locks("fs")], ["b"]
        )

    def test_duplicate_request_id_is_idempotent(self):
        event = LockEvent(
            request_id="same-request", client_id="a", at_s=2.0, fid="file-1", fsid="fs",
            rng=Range(0, 4096), session_id="s-a", recovery_generation=1, inode_version=1,
        )
        first = self.validator.acquire_lock(event)
        second = self.validator.acquire_lock(event)
        self.assertTrue(first.accepted)
        self.assertTrue(second.duplicate)
        self.assertEqual(second.data["lock_handle"], first.data["lock_handle"])
        self.assertEqual(len(self.validator.locks), 1)

    def test_evicted_session_cannot_replay_even_with_current_generation(self):
        first = self._lock("l-a", "a", "s-a", Range(0, 4096))
        old_handle = first.data["lock_handle"]
        self.validator.evict_client(EvictClient("a", 2.5, "fs", session_id="s-a"))
        replay = self._lock(
            "replay-a", "a", "s-a", Range(0, 4096),
            generation=2, version=1, handle=old_handle, at=3.0,
        )
        self.assertFalse(replay.accepted)
        self.assertEqual(replay.code, "SESSION_EVICTED")

    def test_failover_reissues_handle_and_old_handle_cannot_release_current_lock(self):
        first = self._lock("l-a", "a", "s-a", Range(0, 4096), version=1)
        old_handle = first.data["lock_handle"]
        failover = self.validator.failover(Failover(10.0, "fs", new_generation=2))
        self.assertTrue(failover.accepted)
        self.assertEqual(self.validator.locks[old_handle].status, LockStatus.RETIRED)

        self.validator.connect_client(ConnectClient("a", 11.0, "fs", session_id="s-a-new"))
        replay = self._lock(
            "replay-a", "a", "s-a-new", Range(0, 4096),
            generation=2, version=2, handle=old_handle, at=11.1,
        )
        self.assertTrue(replay.accepted, replay.reason)
        new_handle = replay.data["lock_handle"]
        self.assertNotEqual(new_handle, old_handle)

        old_release = self.validator.release_lock(ReleaseLockEvent(
            old_handle, "a", 12.0, fsid="fs", session_id="s-a",
        ))
        self.assertFalse(old_release.accepted)
        self.assertEqual(old_release.code, "STALE_LOCK_HANDLE")
        new_release = self.validator.release_lock(ReleaseLockEvent(
            new_handle, "a", 12.1, fsid="fs", session_id="s-a-new",
        ))
        self.assertTrue(new_release.accepted)

    def test_cross_generation_bundle_rejected(self):
        old = self._lock("l-a", "a", "s-a", Range(0, 4096))
        old_handle = old.data["lock_handle"]
        self.validator.failover(Failover(10.0, "fs", new_generation=2))
        self.validator.connect_client(ConnectClient("b", 11.0, "fs", session_id="s-b-new"))
        new = self._lock("l-b", "b", "s-b-new", Range(0, 4096), generation=2, version=2, at=11.1)
        self.assertTrue(new.accepted)
        bundle = self.validator.validate_lock_bundle(
            [new.data["lock_handle"], old_handle], at_s=11.2, fsid="fs", expected_generation=2,
        )
        self.assertFalse(bundle.accepted)
        self.assertEqual(bundle.code, "CROSS_GENERATION_LOCK_BUNDLE")


if __name__ == "__main__":
    unittest.main()
