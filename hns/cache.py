"""Disk cache for API responses — avoids re-querying identical date ranges."""

import hashlib
import json
import os
import time
from pathlib import Path
from datetime import datetime, timezone


def _cache_key(query: str, start_ts: int, end_ts: int, page: int) -> str:
    """Deterministic cache key for a query + date range + page."""
    raw = f"{query}|{start_ts}|{end_ts}|{page}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


class QueryCache:
    """Simple JSON-file cache for Algolia API responses."""

    def __init__(self, cache_dir: str = "~/.cache/hns", ttl_hours: int = 24):
        self.cache_dir = os.path.expanduser(cache_dir)
        self.ttl_seconds = ttl_hours * 3600
        os.makedirs(self.cache_dir, exist_ok=True)

    def _path(self, key: str) -> str:
        return os.path.join(self.cache_dir, f"{key}.json")

    def get(self, query: str, start_ts: int, end_ts: int, page: int) -> dict | None:
        """Return cached response or None if missing/expired."""
        key = _cache_key(query, start_ts, end_ts, page)
        path = self._path(key)

        if not os.path.isfile(path):
            return None

        try:
            with open(path) as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            return None

        cached_at = data.get("_cached_at", 0)
        if time.time() - cached_at > self.ttl_seconds:
            os.remove(path)
            return None

        return data.get("response")

    def set(self, query: str, start_ts: int, end_ts: int, page: int, response: dict) -> None:
        """Store a response in the cache."""
        key = _cache_key(query, start_ts, end_ts, page)
        path = self._path(key)

        data = {
            "_cached_at": time.time(),
            "_query": query,
            "_start_ts": start_ts,
            "_end_ts": end_ts,
            "_page": page,
            "response": response,
        }

        try:
            with open(path, "w") as f:
                json.dump(data, f)
        except OSError:
            pass  # Cache write failure is non-fatal

    def clear(self, older_than_hours: float | None = None) -> int:
        """Clear cache entries. Returns count of removed files."""
        removed = 0
        cutoff = time.time() - (older_than_hours * 3600) if older_than_hours else 0

        try:
            for fname in os.listdir(self.cache_dir):
                if not fname.endswith(".json"):
                    continue
                fpath = os.path.join(self.cache_dir, fname)
                if older_than_hours is not None:
                    mtime = os.path.getmtime(fpath)
                    if mtime > cutoff:
                        continue
                os.remove(fpath)
                removed += 1
        except OSError:
            pass

        return removed

    def stats(self) -> dict:
        """Return cache statistics."""
        files = 0
        total_size = 0
        try:
            for fname in os.listdir(self.cache_dir):
                if fname.endswith(".json"):
                    fpath = os.path.join(self.cache_dir, fname)
                    files += 1
                    total_size += os.path.getsize(fpath)
        except OSError:
            pass
        return {"files": files, "size_bytes": total_size, "dir": self.cache_dir}
