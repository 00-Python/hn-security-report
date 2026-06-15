"""CLI entry point — argparse-based interface for HN security scanning."""

import argparse
import logging
import sys
from datetime import datetime, timezone, timedelta

from .scanner import scan
from .report import (
    print_summary,
    print_stories,
    write_markdown,
    write_json,
    GREEN,
    RESET,
)


def _valid_date(s: str) -> str:
    """Validate ISO date string."""
    try:
        datetime.fromisoformat(s)
        return s
    except ValueError:
        raise argparse.ArgumentTypeError(f"Invalid date '{s}'. Use YYYY-MM-DD format.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hn-security-report",
        description="Scan Hacker News for security-related stories in a timeframe.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  hn-security-report                          # Last 7 days, terminal output
  hn-security-report -d 2026-06-01            # From June 1 until today
  hn-security-report -s 2026-06-01 -e 2026-06-14  # Specific date range
  hn-security-report -o report.md             # Write markdown report
  hn-security-report -o results.json --json   # Export JSON
  hn-security-report -d 2026-05-01 -m 5       # Only show stories with 5+ points
  hn-security-report --enrich                 # Fetch live comment counts
  hn-security-report --max-show 100           # Show up to 100 stories in terminal
  hn-security-report -d 2026-06-01 --text     # Show story text snippets in terminal
        """,
    )

    parser.add_argument(
        "-s", "--start",
        type=_valid_date,
        help="Start date (YYYY-MM-DD). Default: 7 days ago.",
    )
    parser.add_argument(
        "-e", "--end",
        type=_valid_date,
        help="End date (YYYY-MM-DD). Default: today.",
    )
    parser.add_argument(
        "-d", "--since",
        type=_valid_date,
        help="Shorthand: set start date, end defaults to today. "
             "Same as -s DATE without -e.",
    )
    parser.add_argument(
        "-o", "--output",
        help="Write report to file. Extension determines format: "
             ".md = markdown, .json = JSON. Default: markdown if ambiguous.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Force JSON output format (for use with -o).",
    )
    parser.add_argument(
        "-m", "--min-points",
        type=int,
        default=1,
        help="Minimum HN points to include (default: 1).",
    )
    parser.add_argument(
        "--max",
        type=int,
        default=2000,
        help="Maximum total results (default: 2000).",
    )
    parser.add_argument(
        "--max-show",
        type=int,
        default=50,
        help="Maximum stories to display in terminal (default: 50).",
    )
    parser.add_argument(
        "--enrich",
        action="store_true",
        help="Enrich results with live comment counts via HN Firebase API "
             "(slower, adds ~1 request per result).",
    )
    parser.add_argument(
        "--text",
        action="store_true",
        help="Show story text snippets in terminal output.",
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suppress progress output, only show report.",
    )
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="Only print summary, skip story list.",
    )

    args = parser.parse_args(argv)

    # Configure logging
    logging.basicConfig(
        level=logging.WARNING if args.quiet else logging.INFO,
        format="%(message)s",
    )

    # Resolve dates
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if args.since and args.start:
        print("Warning: both -d/--since and -s/--start provided. Using --since.")
    if args.since:
        args.start = args.since

    end_date = args.end or today
    start_date = args.start or (
        datetime.now(timezone.utc) - timedelta(days=7)
    ).strftime("%Y-%m-%d")

    # Validate date order
    if start_date > end_date:
        print(f"Error: start date ({start_date}) is after end date ({end_date})", file=sys.stderr)
        return 1

    print(f"{GREEN}Scanning HN for security content: {start_date} → {end_date}{RESET}\n")

    # Run scan
    results = scan(
        start_date=start_date,
        end_date=end_date,
        enrich=args.enrich,
        min_points=args.min_points,
        max_results=args.max,
    )

    # Output
    print_summary(results)

    if not args.summary_only:
        print_stories(results, max_show=args.max_show, show_text=args.text)

    if args.output:
        ext = args.output.rsplit(".", 1)[-1].lower() if "." in args.output else "md"
        if args.json:
            write_json(results, args.output)
        elif ext == "json":
            write_json(results, args.output)
        else:
            write_markdown(results, args.output)

    return 0


if __name__ == "__main__":
    sys.exit(main())
