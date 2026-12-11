"""Hard-bounded registries and diagnostic rings.

Live protocol state must never be silently evicted: a full map/queue is a
fail-closed resource condition.  The byte accounting here is conservative and
covers both Python record overhead and explicitly supplied payload bytes.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Generic, Iterator, TypeVar

from .errors import LimitExceeded

K = TypeVar("K")
V = TypeVar("V")
T = TypeVar("T")


def estimate_bytes(value: Any, *, default: int = 96) -> int:
    """Estimate owned bytes for common validator record shapes."""
    if value is None:
        return 0
    if isinstance(value, str):
        return len(value.encode("utf-8")) + 49
    if isinstance(value, (bytes, bytearray, memoryview)):
        return len(bytes(value)) + 33
    if isinstance(value, int):
        return 28
    if isinstance(value, float):
        return 24
    if isinstance(value, (list, tuple, set, frozenset)):
        return sum(estimate_bytes(item, default=default) for item in value) + 56
    if isinstance(value, dict):
        return (
            sum(estimate_bytes(key, default=default) for key in value)
            + sum(estimate_bytes(item, default=default) for item in value.values())
            + 64
        )
    return default


class BoundedRegistry(Generic[K, V]):
    """Dictionary with strict entry-count and byte budgets."""

    def __init__(
        self,
        capacity: int,
        *,
        max_bytes: int | None = None,
        record_overhead: int = 128,
    ) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        if max_bytes is not None and max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.capacity = capacity
        self.max_bytes = max_bytes
        self.record_overhead = record_overhead
        self._data: dict[K, V] = {}
        self._bytes: dict[K, int] = {}
        self.used_bytes = 0

    def __len__(self) -> int:
        return len(self._data)

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __iter__(self) -> Iterator[K]:
        return iter(self._data)

    def __getitem__(self, key: K) -> V:
        return self._data[key]

    def __delitem__(self, key: K) -> None:
        self.remove(key)

    def get(self, key: K, default: V | None = None) -> V | None:
        return self._data.get(key, default)

    def keys(self) -> Any:
        return self._data.keys()

    def values(self) -> Any:
        return self._data.values()

    def items(self) -> Any:
        return self._data.items()

    def snapshot(self) -> dict[K, V]:
        return dict(self._data)

    def add(self, key: K, value: V, *, size_bytes: int | None = None) -> None:
        if key in self._data:
            raise KeyError(key)
        size = self.record_overhead if size_bytes is None else size_bytes
        if size < 0:
            raise ValueError("size_bytes cannot be negative")
        if len(self._data) >= self.capacity:
            raise LimitExceeded(
                f"registry capacity exceeded: capacity={self.capacity} key={key!r}"
            )
        if self.max_bytes is not None and self.used_bytes + size > self.max_bytes:
            raise LimitExceeded(
                "registry byte budget exceeded: "
                f"used={self.used_bytes} add={size} max={self.max_bytes} key={key!r}"
            )
        self._data[key] = value
        self._bytes[key] = size
        self.used_bytes += size

    def put(self, key: K, value: V, *, size_bytes: int | None = None) -> None:
        """Insert or replace; replacement keeps the original charge unless sized."""
        if key in self._data:
            old_size = self._bytes[key]
            new_size = old_size if size_bytes is None else size_bytes
            if self.max_bytes is not None and self.used_bytes - old_size + new_size > self.max_bytes:
                raise LimitExceeded("registry replacement exceeded byte budget")
            self._data[key] = value
            self._bytes[key] = new_size
            self.used_bytes += new_size - old_size
            return
        self.add(key, value, size_bytes=size_bytes)

    def remove(self, key: K) -> V:
        if key not in self._data:
            raise KeyError(key)
        value = self._data.pop(key)
        self.used_bytes -= self._bytes.pop(key)
        return value

    def discard(self, key: K) -> None:
        if key in self._data:
            self.remove(key)

    def clear(self) -> None:
        self._data.clear()
        self._bytes.clear()
        self.used_bytes = 0

    def usage(self) -> dict[str, int | None]:
        return {
            "entries": len(self._data),
            "capacity": self.capacity,
            "used_bytes": self.used_bytes,
            "max_bytes": self.max_bytes,
        }


class BoundedQueue(Generic[T]):
    """FIFO queue with a hard entry cap."""

    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self.capacity = capacity
        self._items: deque[T] = deque()

    def __len__(self) -> int:
        return len(self._items)

    def append(self, item: T) -> None:
        if len(self._items) >= self.capacity:
            raise LimitExceeded(f"queue capacity exceeded: {self.capacity}")
        self._items.append(item)

    def popleft(self) -> T:
        return self._items.popleft()

    def snapshot(self) -> list[T]:
        return list(self._items)


class SampleRing(Generic[T]):
    """Lossy diagnostic ring; unlike live maps it may drop oldest samples."""

    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self.capacity = capacity
        self._items: deque[T] = deque(maxlen=capacity)
        self.total_added = 0
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._items)

    def append(self, item: T) -> None:
        if len(self._items) == self.capacity:
            self.evicted += 1
        self._items.append(item)
        self.total_added += 1

    def snapshot(self) -> list[T]:
        return list(self._items)
