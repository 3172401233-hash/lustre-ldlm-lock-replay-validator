import unittest

from lustre_ldlm_replay_validator.bounded import BoundedQueue, BoundedRegistry, SampleRing
from lustre_ldlm_replay_validator.errors import LimitExceeded


class BoundedRegistryTest(unittest.TestCase):
    def test_entry_cap_is_hard(self):
        registry = BoundedRegistry[str, int](2)
        registry.add("a", 1)
        registry.add("b", 2)
        with self.assertRaises(LimitExceeded):
            registry.add("c", 3)
        registry.remove("a")
        registry.add("c", 3)
        self.assertEqual(set(registry), {"b", "c"})

    def test_byte_cap_is_hard(self):
        registry = BoundedRegistry[str, bytes](4, max_bytes=20, record_overhead=0)
        registry.add("a", b"a" * 10, size_bytes=10)
        with self.assertRaises(LimitExceeded):
            registry.add("b", b"b" * 11, size_bytes=11)
        self.assertEqual(registry.used_bytes, 10)

    def test_replacement_adjusts_byte_accounting(self):
        registry = BoundedRegistry[str, int](2, max_bytes=100, record_overhead=10)
        registry.put("a", 1)
        self.assertEqual(registry.used_bytes, 10)
        registry.put("a", 2, size_bytes=20)
        self.assertEqual(registry.used_bytes, 20)


class BoundedQueueAndRingTest(unittest.TestCase):
    def test_queue_cap(self):
        queue = BoundedQueue[int](1)
        queue.append(1)
        with self.assertRaises(LimitExceeded):
            queue.append(2)
        self.assertEqual(queue.popleft(), 1)

    def test_ring_is_lossy_diagnostic(self):
        ring = SampleRing[int](2)
        ring.append(1)
        ring.append(2)
        ring.append(3)
        self.assertEqual(ring.snapshot(), [2, 3])
        self.assertEqual(ring.evicted, 1)


if __name__ == "__main__":
    unittest.main()
