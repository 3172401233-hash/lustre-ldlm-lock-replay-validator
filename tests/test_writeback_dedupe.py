import unittest

from lustre_ldlm_replay_validator.coordinator import LustreReplayValidator
from lustre_ldlm_replay_validator.models import (
    AckWritebackEvent,
    ConnectClient,
    LockEvent,
    PageWrite,
    Range,
    ResourceLimits,
    WritebackEvent,
)


class WritebackDedupeTest(unittest.TestCase):
    def setUp(self):
        self.validator = LustreReplayValidator(ResourceLimits())
        self.validator.connect_client(ConnectClient("a", 1.0, "fs", session_id="s-a"))
        lock = self.validator.acquire_lock(LockEvent(
            request_id="lock-a", client_id="a", at_s=2.0, fid="file-1", fsid="fs",
            rng=Range(0, 8192), session_id="s-a", recovery_generation=1, inode_version=1,
        ))
        self.assertTrue(lock.accepted)
        self.handle = lock.data["lock_handle"]

    def _write(self, writeback_id, expected_version, data=b"payload", dirty_version=1,
               offset=0, at=3.0, replay=False):
        return self.validator.submit_writeback(WritebackEvent(
            writeback_id=writeback_id, client_id="a", at_s=at, fid="file-1",
            pages=[PageWrite("page-1", offset, data, dirty_version=dirty_version)],
            fsid="fs", session_id="s-a", lock_handle=self.handle,
            recovery_generation=1, expected_inode_version=expected_version, replay=replay,
        ))

    def test_version_advances_and_stale_version_rejected(self):
        first = self._write("wb-1", 1, b"one")
        self.assertTrue(first.accepted)
        self.assertEqual(first.data["new_inode_version"], 2)
        stale = self._write("wb-2", 1, b"two", at=4.0)
        self.assertFalse(stale.accepted)
        self.assertEqual(stale.code, "INODE_VERSION_MISMATCH")

    def test_same_writeback_id_applies_once(self):
        first = self._write("wb-id", 1, b"exactly-once")
        replay = self._write("wb-id", 1, b"exactly-once", at=3.1, replay=True)
        self.assertTrue(first.accepted)
        self.assertTrue(replay.duplicate)
        self.assertEqual(len(self.validator.oracle.applied_writeback_ids), 1)
        self.assertEqual(
            self.validator.oracle.file_bytes("fs", "file-1")[:12], b"exactly-once",
        )
        ack = self.validator.ack_writeback(AckWritebackEvent("wb-id", 3.2))
        self.assertTrue(ack.accepted)
        self.assertEqual(len(self.validator.dirty_pages), 0)

    def test_same_page_generation_in_new_batch_is_duplicate(self):
        first = self._write("wb-first", 1, b"first-page", dirty_version=1)
        self.assertTrue(first.accepted)
        duplicate_page = self._write("wb-second", 2, b"second-page", dirty_version=1, at=4.0)
        self.assertFalse(duplicate_page.accepted)
        self.assertEqual(duplicate_page.code, "DUPLICATE_PAGE_REPLAY")
        self.assertEqual(len(self.validator.oracle.applied_writeback_ids), 1)

    def test_higher_page_version_is_accepted(self):
        first = self._write("wb-first", 1, b"v1-data", dirty_version=1)
        second = self._write("wb-second", 2, b"v2-data-longer", dirty_version=2, at=4.0)
        self.assertTrue(first.accepted)
        self.assertTrue(second.accepted, second.reason)
        image = self.validator.oracle.file_bytes("fs", "file-1")
        self.assertTrue(image.startswith(b"v2-data-longer"))

    def test_page_outside_lock_range_rejected(self):
        narrow = LustreReplayValidator(ResourceLimits())
        narrow.connect_client(ConnectClient("a", 1.0, "fs2", session_id="s"))
        lock = narrow.acquire_lock(LockEvent(
            "l", "a", 2.0, "f", fsid="fs2", rng=Range(0, 128),
            session_id="s", recovery_generation=1, inode_version=1,
        ))
        result = narrow.submit_writeback(WritebackEvent(
            "wb", "a", 3.0, "f", [PageWrite("p", 4096, b"x" * 64)], fsid="fs2",
            session_id="s", lock_handle=lock.data["lock_handle"],
            recovery_generation=1, expected_inode_version=1,
        ))
        self.assertFalse(result.accepted)
        self.assertEqual(result.code, "LOCK_RANGE_NOT_COVERED")


if __name__ == "__main__":
    unittest.main()
