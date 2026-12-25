"""Bounded LRU+TTL cache with metrics and in-flight deduplication.

get/set: O(1) average (hash map + doubly-linked order via OrderedDict).
Space: O(capacity). Request coalescing: one in-flight factory per key.
"""
from __future__ import annotations

import asyncio
import hashlib
import time
from collections import OrderedDict
from dataclasses import dataclass, field


@dataclass
class CacheMetrics:
    hits: int = 0
    misses: int = 0
    evictions: int = 0
    sets: int = 0

    @property
    def hit_ratio(self) -> float:
        t = self.hits + self.misses
        return round(self.hits / t, 3) if t else 0.0


@dataclass
class TTLCache:
    maxsize: int = 512
    ttl_seconds: float = 900.0
    _data: OrderedDict = field(default_factory=OrderedDict)
    _inflight: dict = field(default_factory=dict)
    metrics: CacheMetrics = field(default_factory=CacheMetrics)

    def get(self, key: str):
        item = self._data.get(key)
        if item is None:
            self.metrics.misses += 1
            return None
        value, expires = item
        if time.monotonic() > expires:
            del self._data[key]
            self.metrics.misses += 1
            return None
        self._data.move_to_end(key)
        self.metrics.hits += 1
        return value

    def set(self, key: str, value, ttl: float | None = None) -> None:
        self.metrics.sets += 1
        self._data[key] = (value, time.monotonic() + (ttl or self.ttl_seconds))
        self._data.move_to_end(key)
        while len(self._data) > self.maxsize:
            self._data.popitem(last=False)
            self.metrics.evictions += 1

    def clear(self) -> None:
        self._data.clear()

    def __len__(self) -> int:
        return len(self._data)

    async def get_or_set(self, key: str, factory) -> object:
        """factory: async callable. Concurrent identical keys share one call."""
        hit = self.get(key)
        if hit is not None:
            return hit
        task = self._inflight.get(key)
        if task is None:
            async def _run():
                try:
                    v = await factory()
                    self.set(key, v)
                    return v
                finally:
                    self._inflight.pop(key, None)
            task = asyncio.ensure_future(_run())
            self._inflight[key] = task
        return await asyncio.shield(task)


def cache_key(*parts: str) -> str:
    """Content-addressable key. O(total length)."""
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]
