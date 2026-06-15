"""Core scanner — queries HN Algolia search API, deduplicates, enriches results."""

import time
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
import json

from .keywords import classify_hit, QUERY_GROUPS

log = logging.getLogger(__name__)

ALGOLIA_BASE = "https://hn.algolia.com/api/v1"
HN_ITEM_URL = "https://hacker-news.firebaseio.com/v0/item/{}.json"
HN_THREAD_URL = "https://news.ycombinator.com/item?id={}"
HITS_PER_PAGE = 200  # Algolia max
MAX_PAGES_PER_QUERY = 5  # 1000 results per query group max
REQUEST_DELAY = 0.6  # seconds between API calls (be polite)


@dataclass
class HNResult:
    """A single Hacker News result relevant to security."""
    object_id: str
    title: str
    url: str | None
    hn_url: str
    author: str
    points: int
    num_comments: int
    created_at: datetime
    story_text: str | None
    severity: str = "low"
    category: str = "misc"
    match_query: str = ""

    @property
    def age_days(self) -> float:
        delta = datetime.now(timezone.utc) - self.created_at
        return delta.total_seconds() / 86400

    @property
    def display_date(self) -> str:
        return self.created_at.strftime("%Y-%m-%d")

    def to_dict(self) -> dict:
        return {
            "object_id": self.object_id,
            "title": self.title,
            "url": self.url,
            "hn_url": self.hn_url,
            "author": self.author,
            "points": self.points,
            "num_comments": self.num_comments,
            "created_at": self.created_at.isoformat(),
            "severity": self.severity,
            "category": self.category,
            "match_query": self.match_query,
        }


def _http_get(url: str) -> dict | list | None:
    """GET a JSON endpoint, return parsed JSON or None on failure."""
    req = Request(url, headers={"User-Agent": "hn-security-report/1.0"})
    try:
        with urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except (URLError, HTTPError, json.JSONDecodeError, OSError) as e:
        log.warning("HTTP error for %s: %s", url[:120], e)
        return None


def _parse_algolia_date(ts: str) -> datetime:
    """Parse Algolia created_at into UTC datetime. Handles ISO8601."""
    try:
        # Algolia returns "2024-01-15T14:30:00.000Z" or similar
        ts_clean = ts.replace("Z", "+00:00")
        return datetime.fromisoformat(ts_clean)
    except (ValueError, TypeError):
        return datetime.now(timezone.utc)


def search_group(
    query: str,
    start_ts: int,
    end_ts: int,
    group_name: str = "",
) -> list[HNResult]:
    """Search HN Algolia for one query group, within [start_ts, end_ts].

    Returns deduplicated results across all pages for this query.
    """
    results: dict[str, HNResult] = {}
    numeric_filter = f"created_at_i>={start_ts},created_at_i<={end_ts}"

    for page in range(MAX_PAGES_PER_QUERY):
        params = {
            "query": query,
            "tags": "story",
            "numericFilters": numeric_filter,
            "hitsPerPage": HITS_PER_PAGE,
            "page": page,
        }
        url = f"{ALGOLIA_BASE}/search_by_date?{urlencode(params)}"
        data = _http_get(url)

        if not data or not isinstance(data, dict):
            break

        hits = data.get("hits", [])
        if not hits:
            break

        for hit in hits:
            oid = hit.get("objectID", "")
            if oid in results:
                continue

            created = _parse_algolia_date(hit.get("created_at", ""))

            sev, cat = classify_hit(
                hit.get("title", ""),
                hit.get("story_text") or "",
            )

            results[oid] = HNResult(
                object_id=oid,
                title=hit.get("title", "(no title)"),
                url=hit.get("url"),
                hn_url=HN_THREAD_URL.format(oid),
                author=hit.get("author", "unknown"),
                points=hit.get("points", 0),
                num_comments=hit.get("num_comments", 0),
                created_at=created,
                story_text=hit.get("story_text"),
                severity=sev,
                category=cat,
                match_query=group_name,
            )

        nb_pages = data.get("nbPages", 0)
        if page + 1 >= nb_pages:
            break

        time.sleep(REQUEST_DELAY)

    return list(results.values())


def enrich_with_comments(results: list[HNResult]) -> None:
    """Enrich results with full comment counts via the Firebase API.

    The Algolia API sometimes has stale comment counts.
    This step is optional and adds ~1 request per result.
    """
    for r in results:
        url = HN_ITEM_URL.format(r.object_id)
        data = _http_get(url)
        if data and isinstance(data, dict):
            descendants = data.get("descendants")
            if descendants is not None:
                r.num_comments = descendants
        time.sleep(0.05)  # Firebase API is fast, light delay


def scan(
    start_date: str,
    end_date: str,
    query_groups: list[tuple[str, str]] | None = None,
    enrich: bool = False,
    min_points: int = 0,
    max_results: int = 2000,
) -> list[HNResult]:
    """Run a full security scan of HN between start_date and end_date.

    Args:
        start_date: ISO date string, e.g. "2026-06-01"
        end_date: ISO date string, e.g. "2026-06-15"
        query_groups: Optional list of (name, query_string) tuples.
                      Uses default QUERY_GROUPS if not provided.
        enrich: If True, enrich each result via HN Firebase API.
        min_points: Filter out results below this point threshold.
        max_results: Cap total results (deduplicated across groups).

    Returns:
        List of HNResult objects, sorted by points desc.
    """
    # Parse dates to Unix timestamps
    start_dt = datetime.fromisoformat(start_date).replace(tzinfo=timezone.utc)
    end_dt = datetime.fromisoformat(end_date).replace(
        hour=23, minute=59, second=59, tzinfo=timezone.utc
    )
    start_ts = int(start_dt.timestamp())
    end_ts = int(end_dt.timestamp())

    groups = query_groups if query_groups is not None else QUERY_GROUPS

    log.info(
        "Scanning HN from %s to %s (%d query groups)...",
        start_date, end_date, len(groups),
    )

    all_results: dict[str, HNResult] = {}

    for name, query in groups:
        log.info("  Group '%s': searching...", name)
        group_results = search_group(query, start_ts, end_ts, group_name=name)
        log.info("  Group '%s': %d raw results", name, len(group_results))

        for r in group_results:
            if r.object_id not in all_results:
                all_results[r.object_id] = r
            else:
                # Merge: keep the first matching group name
                pass

        if len(all_results) >= max_results:
            log.info("  Hit max_results cap (%d), stopping.", max_results)
            break

    results = list(all_results.values())

    # Filter by min_points
    if min_points > 0:
        results = [r for r in results if r.points >= min_points]

    # Sort by points desc, then date desc
    results.sort(key=lambda r: (r.points, r.created_at.timestamp()), reverse=True)

    # Trim to max_results
    results = results[:max_results]

    # Optional enrichment
    if enrich and results:
        log.info("Enriching %d results via HN API...", len(results))
        enrich_with_comments(results)

    log.info("Scan complete: %d unique results.", len(results))
    return results
