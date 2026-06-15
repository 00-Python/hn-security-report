"""CLI entry point — production-ready argparse interface for HN security scanning.

Usage:
    hns                           # Last 7 days
    hns -d 2026-05-01             # Since May 1
    hns -s 2026-05-01 -e 2026-05-31  # Specific month
    hns -d 2026-05-01 -o report.md    # Markdown export
    hns --install                     # Write default config
    hns --clear-cache                 # Clear cache
    hns --cache-stats                 # Show cache stats
"""

import argparse
import logging
import sys
from datetime import datetime, timezone, timedelta

from .scanner import scan
from .config import load_config, write_default_config, get_default_config_path
from .cache import QueryCache
from .report import (
    print_summary,
    print_stories,
    write_markdown,
    write_json,
    GREEN,
    YELLOW,
    RED,
    DIM,
    RESET,
    BOLD,
)


def _valid_date(s: str) -> str:
    """Validate ISO date string."""
    try:
        datetime.fromisoformat(s)
        return s
    except ValueError:
        raise argparse.ArgumentTypeError(f"Invalid date '{s}'. Use YYYY-MM-DD format.")


def _positive_int(s: str) -> int:
    v = int(s)
    if v < 1:
        raise argparse.ArgumentTypeError(f"Must be >= 1, got {v}")
    return v


def cmd_install() -> int:
    """Write default config file."""
    path = write_default_config()
    print(f"{GREEN}Config written to: {path}{RESET}")
    print(f"  Edit this file to customize queries, threads, cache, filters.")
    return 0


def cmd_cache_stats(cache: QueryCache) -> int:
    """Show cache statistics."""
    stats = cache.stats()
    size_mb = stats["size_bytes"] / (1024 * 1024)
    print(f"{BOLD}Cache Stats{RESET}")
    print(f"  Directory : {stats['dir']}")
    print(f"  Files     : {stats['files']}")
    print(f"  Size      : {size_mb:.1f} MB")
    return 0


def cmd_clear_cache(cache: QueryCache, older_than: float | None) -> int:
    """Clear cache entries."""
    removed = cache.clear(older_than_hours=older_than)
    print(f"{GREEN}Cleared {removed} cache entries.{RESET}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hns",
        description="Scan Hacker News for security-related stories in a timeframe.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  hns                                   # Last 7 days, terminal output
  hns -d 2026-05-01                     # Since May 1 until today
  hns -s 2026-06-01 -e 2026-06-14       # Specific date range
  hns -d 2026-05-01 -o report.md        # Write markdown report
  hns -d 2026-05-01 -o data.json --json # Export JSON
  hns -d 2026-05-01 -m 5 --threads 10   # Min 5 pts, 10 concurrent threads
  hns --install                         # Write default config to ~/.config/hns/
  hns --clear-cache                     # Clear all cached API responses
  hns --cache-stats                     # Show cache size/entries
  hns --enrich -d 2026-05-01            # Live comment counts from HN API
  hns --text --max-show 100             # Show story snippets, up to 100 stories
  hns --summary-only -d 2026-05-01      # Only print summary stats
        """,
    )

    # ── Date range ──
    date_group = parser.add_argument_group("Date Range")
    date_group.add_argument(
        "-s", "--start",
        type=_valid_date,
        help="Start date (YYYY-MM-DD). Default: 7 days ago.",
    )
    date_group.add_argument(
        "-e", "--end",
        type=_valid_date,
        help="End date (YYYY-MM-DD). Default: today.",
    )
    date_group.add_argument(
        "-d", "--since",
        type=_valid_date,
        help="Shorthand: set start date, end defaults to today.",
    )

    # ── Output ──
    output_group = parser.add_argument_group("Output")
    output_group.add_argument(
        "-o", "--output",
        help="Write report to file. .md = markdown, .json = JSON.",
    )
    output_group.add_argument(
        "--json",
        action="store_true",
        help="Force JSON output format.",
    )
    output_group.add_argument(
        "--summary-only",
        action="store_true",
        help="Only print summary, skip story list.",
    )
    output_group.add_argument(
        "--text",
        action="store_true",
        help="Show story text snippets in terminal output.",
    )
    output_group.add_argument(
        "--max-show",
        type=_positive_int,
        default=None,
        help="Maximum stories to display in terminal (default: 50).",
    )

    # ── Filtering ──
    filter_group = parser.add_argument_group("Filtering")
    filter_group.add_argument(
        "-m", "--min-points",
        type=int,
        default=None,
        help="Minimum HN points to include (default: 1).",
    )
    filter_group.add_argument(
        "--min-comments",
        type=int,
        default=None,
        help="Minimum HN comments to include (default: 0).",
    )
    filter_group.add_argument(
        "--max",
        type=int,
        default=None,
        help="Maximum total results (default: 2000).",
    )
    filter_group.add_argument(
        "--exclude",
        type=str,
        default=None,
        help="Comma-separated keywords to exclude from results.",
    )

    # ── Performance ──
    perf_group = parser.add_argument_group("Performance")
    perf_group.add_argument(
        "--threads",
        type=_positive_int,
        default=None,
        help="Number of concurrent API requests (default: 5).",
    )
    perf_group.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable response caching.",
    )
    perf_group.add_argument(
        "--enrich",
        action="store_true",
        help="Fetch live comment counts via HN Firebase API (slower).",
    )

    # ── Config / Maintenance ──
    maint_group = parser.add_argument_group("Config & Maintenance")
    maint_group.add_argument(
        "--config",
        type=str,
        default=None,
        help="Path to custom config file.",
    )
    maint_group.add_argument(
        "--install",
        action="store_true",
        help="Write default config to ~/.config/hns/config.yaml and exit.",
    )
    maint_group.add_argument(
        "--clear-cache",
        action="store_true",
        help="Clear all cached API responses and exit.",
    )
    maint_group.add_argument(
        "--clear-cache-older",
        type=float,
        default=None,
        metavar="HOURS",
        help="Clear cache entries older than HOURS hours.",
    )
    maint_group.add_argument(
        "--cache-stats",
        action="store_true",
        help="Show cache statistics and exit.",
    )

    # ── Logging ──
    log_group = parser.add_argument_group("Logging")
    log_group.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suppress progress output.",
    )
    log_group.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose/debug logging.",
    )

    args = parser.parse_args(argv)

    # ── Handle maintenance commands (no scan needed) ──
    cfg = load_config(config_path=args.config)
    cache = QueryCache(
        cache_dir=cfg.cache.dir,
        ttl_hours=cfg.cache.ttl_hours,
    )

    if args.install:
        return cmd_install()

    if args.clear_cache or args.clear_cache_older is not None:
        return cmd_clear_cache(cache, args.clear_cache_older)

    if args.cache_stats:
        return cmd_cache_stats(cache)

    # ── Configure logging ──
    log_level = logging.DEBUG if args.verbose else (logging.WARNING if args.quiet else logging.INFO)
    logging.basicConfig(
        level=log_level,
        format="%(message)s",
    )

    # ── Resolve dates ──
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if args.since and args.start:
        print(f"{YELLOW}Warning: both -d/--since and -s/--start provided. Using --since.{RESET}",
              file=sys.stderr)
    if args.since:
        args.start = args.since

    end_date = args.end or today
    start_date = args.start or (
        datetime.now(timezone.utc) - timedelta(days=7)
    ).strftime("%Y-%m-%d")

    if start_date > end_date:
        print(f"{RED}Error: start date ({start_date}) is after end date ({end_date}){RESET}",
              file=sys.stderr)
        return 1

    # ── Merge CLI args with config defaults ──
    min_points = args.min_points if args.min_points is not None else cfg.output.min_points
    max_results = args.max if args.max is not None else cfg.output.max_results
    max_show = args.max_show if args.max_show is not None else cfg.output.max_show
    threads = args.threads if args.threads is not None else cfg.scanner.concurrent_requests
    no_cache = args.no_cache

    # Apply CLI filters to config (temporary override)
    if args.min_comments is not None:
        cfg.filters.min_comments = args.min_comments
    if args.exclude is not None:
        cfg.filters.exclude_keywords = [k.strip() for k in args.exclude.split(",") if k.strip()]

    print(f"{GREEN}HN Security Report  {DIM}{start_date} → {end_date}  "
          f"threads={threads}  cache={'off' if no_cache else 'on'}{RESET}\n")

    # ── Run scan ──
    results = scan(
        start_date=start_date,
        end_date=end_date,
        enrich=args.enrich,
        min_points=min_points,
        max_results=max_results,
        config=cfg,
        cache=cache if not no_cache else None,
        threads=threads,
        no_cache=no_cache,
    )

    # ── Output ──
    print_summary(results)

    if not args.summary_only:
        print_stories(results, max_show=max_show, show_text=args.text)

    if args.output:
        ext = args.output.rsplit(".", 1)[-1].lower() if "." in args.output else "md"
        if args.json or ext == "json":
            write_json(results, args.output)
        else:
            write_markdown(results, args.output)

    return 0


if __name__ == "__main__":
    sys.exit(main())
