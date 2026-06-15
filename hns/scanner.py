"""Core scanner — concurrent HN Algolia search with caching, retries, dedup."""

import time
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
import json

from .keywords import classify_hit, QUERIES
from .cache import QueryCache
from .config import Config, load_config

log = logging.getLogger(__name__)

ALGOLIA_BASE = "https://hn.algolia.com/api/v1"
HN_ITEM_URL = "https://hacker-news.firebaseio.com/v0/item/{}.json"
HN_THREAD_URL = "https://news.ycombinator.com/item?id={}"

# Defaults (overridden by config)
DEFAULT_HITS_PER_PAGE = 200
DEFAULT_MAX_PAGES = 5
DEFAULT_DELAY = 0.6
DEFAULT_CONCURRENT = 5
DEFAULT_TIMEOUT = 15
DEFAULT_RETRIES = 3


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


def _http_get(url: str, timeout: int = DEFAULT_TIMEOUT, retries: int = DEFAULT_RETRIES) -> dict | list | None:
    """GET a JSON endpoint with retry logic. Returns parsed JSON or None."""
    last_error = None
    for attempt in range(retries):
        try:
            req = Request(url, headers={"User-Agent": "hn-security-report/1.0"})
            with urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode())
        except HTTPError as e:
            if e.code == 429:
                wait = min(2 ** attempt, 30)
                log.debug("Rate limited, waiting %ds (attempt %d/%d)", wait, attempt + 1, retries)
                time.sleep(wait)
                continue
            last_error = e
            break  # Non-429 HTTP error, don't retry
        except (URLError, json.JSONDecodeError, OSError) as e:
            last_error = e
            if attempt < retries - 1:
                wait = min(1.0 * (attempt + 1), 5)
                log.debug("Request failed, retrying in %.1fs: %s", wait, e)
                time.sleep(wait)

    log.debug("HTTP error after %d retries for %s: %s", retries, url[:120], last_error)
    return None


def _parse_algolia_date(ts: str) -> datetime:
    """Parse Algolia created_at into UTC datetime."""
    try:
        ts_clean = ts.replace("Z", "+00:00")
        return datetime.fromisoformat(ts_clean)
    except (ValueError, TypeError):
        return datetime.now(timezone.utc)


def _parse_hit(hit: dict, group_name: str) -> HNResult:
    """Parse a single Algolia hit into HNResult with classification."""
    created = _parse_algolia_date(hit.get("created_at", ""))
    sev, cat = classify_hit(
        hit.get("title", ""),
        hit.get("story_text") or "",
    )
    return HNResult(
        object_id=hit.get("objectID", ""),
        title=hit.get("title", "(no title)"),
        url=hit.get("url"),
        hn_url=HN_THREAD_URL.format(hit.get("objectID", "")),
        author=hit.get("author", "unknown"),
        points=hit.get("points", 0),
        num_comments=hit.get("num_comments", 0),
        created_at=created,
        story_text=hit.get("story_text"),
        severity=sev,
        category=cat,
        match_query=group_name,
    )


def _search_pages(
    query: str,
    start_ts: int,
    end_ts: int,
    group_name: str,
    config: Config,
    cache: QueryCache | None,
) -> list[HNResult]:
    """Fetch all pages for a single query. Uses cache if available."""
    results: dict[str, HNResult] = {}
    numeric_filter = f"created_at_i>={start_ts},created_at_i<={end_ts}"
    hits_per_page = config.scanner.hits_per_page
    max_pages = config.scanner.max_pages_per_query

    for page in range(max_pages):
        # Check cache first
        if cache and cache.cache_enabled if hasattr(cache, 'cache_enabled') else True:
            cached = cache.get(query, start_ts, end_ts, page)
            if cached is not None:
                data = cached
            else:
                params = {
                    "query": query,
                    "tags": "story",
                    "numericFilters": numeric_filter,
                    "hitsPerPage": hits_per_page,
                    "page": page,
                }
                url = f"{ALGOLIA_BASE}/search_by_date?{urlencode(params)}"
                data = _http_get(url, timeout=config.scanner.timeout, retries=config.scanner.retries)
                if data and isinstance(data, dict) and cache:
                    cache.set(query, start_ts, end_ts, page, data)
        else:
            params = {
                "query": query,
                "tags": "story",
                "numericFilters": numeric_filter,
                "hitsPerPage": hits_per_page,
                "page": page,
            }
            url = f"{ALGOLIA_BASE}/search_by_date?{urlencode(params)}"
            data = _http_get(url, timeout=config.scanner.timeout, retries=config.scanner.retries)

        if not data or not isinstance(data, dict):
            break

        hits = data.get("hits", [])
        if not hits:
            break

        for hit in hits:
            oid = hit.get("objectID", "")
            if oid not in results:
                results[oid] = _parse_hit(hit, group_name)

        nb_pages = data.get("nbPages", 0)
        if page + 1 >= nb_pages:
            break

        # Delay between pages
        time.sleep(config.scanner.request_delay)

    return list(results.values())


def _enrich_batch(results: list[HNResult], config: Config) -> None:
    """Enrich a batch of results with live comment counts via Firebase API."""
    for r in results:
        url = HN_ITEM_URL.format(r.object_id)
        data = _http_get(url, timeout=10, retries=2)
        if data and isinstance(data, dict):
            descendants = data.get("descendants")
            if descendants is not None:
                r.num_comments = descendants
        time.sleep(0.05)


def scan(
    start_date: str,
    end_date: str,
    queries: list[tuple[str, str]] | None = None,
    enrich: bool = False,
    min_points: int = 0,
    max_results: int = 2000,
    config: Config | None = None,
    cache: QueryCache | None = None,
    threads: int | None = None,
    no_cache: bool = False,
) -> list[HNResult]:
    """Run a concurrent security scan of HN between start_date and end_date.

    Args:
        start_date: ISO date string, e.g. "2026-06-01"
        end_date: ISO date string, e.g. "2026-06-15"
        queries: Optional list of (name, query_string) tuples.
        enrich: If True, enrich each result via HN Firebase API (slower).
        min_points: Filter out results below this point threshold.
        max_results: Cap total results.
        config: Optional Config object. Loads default if not provided.
        cache: Optional QueryCache. Created from config if not provided.
        threads: Override concurrent thread count.
        no_cache: Disable caching entirely.

    Returns:
        List of HNResult objects, sorted by points desc.
    """
    if config is None:
        config = load_config()

    if cache is None and not no_cache:
        cache = QueryCache(
            cache_dir=config.cache.dir,
            ttl_hours=config.cache.ttl_hours,
        )
    elif no_cache:
        cache = None

    # Parse dates to Unix timestamps
    start_dt = datetime.fromisoformat(start_date).replace(tzinfo=timezone.utc)
    end_dt = datetime.fromisoformat(end_date).replace(
        hour=23, minute=59, second=59, tzinfo=timezone.utc
    )
    start_ts = int(start_dt.timestamp())
    end_ts = int(end_dt.timestamp())

    qlist = queries if queries is not None else QUERIES

    # Add extra queries from config
    if config.extra_queries:
        qlist = list(qlist) + config.extra_queries

    n_threads = threads or config.scanner.concurrent_requests

    log.info(
        "Scanning HN from %s to %s (%d queries, %d threads)...",
        start_date, end_date, len(qlist), n_threads,
    )

    all_results: dict[str, HNResult] = {}
    completed = 0
    failed = 0

    with ThreadPoolExecutor(max_workers=n_threads) as executor:
        futures = {
            executor.submit(
                _search_pages,
                query, start_ts, end_ts, name, config, cache,
            ): name
            for name, query in qlist
        }

        for future in as_completed(futures):
            name = futures[future]
            try:
                group_results = future.result()
                completed += 1
                log.info(
                    "  [%3d/%3d] %-25s → %4d results",
                    completed, len(qlist), name, len(group_results),
                )
                for r in group_results:
                    if r.object_id not in all_results:
                        all_results[r.object_id] = r
            except Exception as e:
                failed += 1
                log.warning("  [%3d/%3d] %-25s → FAILED: %s", completed + 1, len(qlist), name, e)

    results = list(all_results.values())

    # Apply filters from config
    if config.filters.exclude_keywords:
        results = [
            r for r in results
            if not any(
                kw.lower() in r.title.lower() or
                kw.lower() in (r.story_text or "").lower()
                for kw in config.filters.exclude_keywords
            )
        ]

    if config.filters.exclude_domains:
        results = [
            r for r in results
            if not any(
                domain in (r.url or "")
                for domain in config.filters.exclude_domains
            )
        ]

    if config.filters.min_comments > 0:
        results = [r for r in results if r.num_comments >= config.filters.min_comments]

    # Apply min_points (CLI arg overrides config filter)
    effective_min_points = max(min_points, config.filters.min_points)
    if effective_min_points > 0:
        results = [r for r in results if r.points >= effective_min_points]

    # Sort by points desc, then date desc
    results.sort(key=lambda r: (r.points, r.created_at.timestamp()), reverse=True)

    # Trim to max_results
    results = results[:max_results]

    # Optional enrichment
    if enrich and results:
        log.info("Enriching %d results via HN API...", len(results))
        _enrich_batch(results, config)

    log.info(
        "Scan complete: %d results (%d queries ok, %d failed, %d cached).",
        len(results), completed, failed,
        cache.stats()["files"] if cache else 0,
    )

    return results
