"""Report generation — terminal output and markdown file export."""

from datetime import datetime, timezone
from typing import TextIO
import sys

from .scanner import HNResult

# ANSI color codes
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
YELLOW = "\033[33m"
GREEN = "\033[32m"
BLUE = "\033[34m"
CYAN = "\033[36m"
MAGENTA = "\033[35m"
RESET = "\033[0m"

SEVERITY_COLORS = {
    "critical": RED + BOLD,
    "high": RED,
    "medium": YELLOW,
    "low": DIM,
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
CATEGORY_NAMES = {
    "vuln": "Vulnerability",
    "exploit": "Exploit",
    "threat": "Threat/Breach",
    "patch": "Patch/Fix",
    "disclosure": "Disclosure",
    "misc": "Other",
}


def _sev_label(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "")
    return f"{color}{severity.upper():>8}{RESET}"


def _truncate(text: str, width: int = 100) -> str:
    if len(text) <= width:
        return text
    return text[: width - 3] + "..."


def print_summary(results: list[HNResult], file: TextIO = sys.stdout) -> None:
    """Print a one-screen summary table to the terminal."""
    if not results:
        print(f"\n{YELLOW}No security-related stories found in the given timeframe.{RESET}\n")
        return

    # Counts
    sev_counts: dict[str, int] = {}
    cat_counts: dict[str, int] = {}
    for r in results:
        sev_counts[r.severity] = sev_counts.get(r.severity, 0) + 1
        cat_counts[r.category] = cat_counts.get(r.category, 0) + 1

    total_points = sum(r.points for r in results)
    total_comments = sum(r.num_comments for r in results)
    date_range = (
        f"{results[-1].display_date} → {results[0].display_date}"
        if results else "N/A"
    )

    print()
    print(f"{BOLD}{'='*80}{RESET}")
    print(f"{BOLD}  HN SECURITY REPORT{RESET}")
    print(f"{BOLD}{'='*80}{RESET}")
    print(f"  Date range : {date_range}")
    print(f"  Stories    : {len(results)}")
    print(f"  Total pts  : {total_points}")
    print(f"  Comments   : {total_comments}")
    print(f"  Severity   : ", end="")
    parts = []
    for sev in ["critical", "high", "medium", "low"]:
        if sev in sev_counts:
            color = SEVERITY_COLORS.get(sev, "")
            parts.append(f"{color}{sev}={sev_counts[sev]}{RESET}")
    print(", ".join(parts))
    print(f"  Categories : ", end="")
    parts = []
    for cat, count in sorted(cat_counts.items()):
        parts.append(f"{cat}={count}")
    print(", ".join(parts))
    print(f"{BOLD}{'='*80}{RESET}")
    print()


def print_stories(
    results: list[HNResult],
    max_show: int = 50,
    file: TextIO = sys.stdout,
    show_text: bool = False,
) -> None:
    """Print detailed story listings grouped by severity."""
    if not results:
        return

    # Sort by severity then points
    sorted_results = sorted(
        results,
        key=lambda r: (SEVERITY_ORDER.get(r.severity, 99), -r.points),
    )

    shown = 0
    current_sev = None

    for r in sorted_results:
        if shown >= max_show:
            print(
                f"\n{DIM}... and {len(results) - max_show} more stories "
                f"(use --max-show to increase or -o report.md for full export){RESET}\n"
            )
            break

        if r.severity != current_sev:
            current_sev = r.severity
            color = SEVERITY_COLORS.get(current_sev, "")
            print(f"\n{color}{BOLD}── {current_sev.upper()} ──{RESET}")

        shown += 1

        # Title line
        print(f"  {_sev_label(r.severity)}  {BOLD}{_truncate(r.title, 95)}{RESET}")

        # Meta line
        url_display = r.url if r.url else r.hn_url
        domain = ""
        if r.url:
            try:
                from urllib.parse import urlparse
                domain = urlparse(r.url).netloc
                if domain.startswith("www."):
                    domain = domain[4:]
            except Exception:
                pass

        meta = (
            f"  {DIM}{'':>9}{r.points:>4} pts  "
            f"{r.num_comments:>4} comments  "
            f"{r.display_date}{RESET}"
        )
        if domain:
            meta += f"  {DIM}({domain}){RESET}"
        print(meta)

        # URL
        print(f"  {DIM}{'':>9}{CYAN}{r.hn_url}{RESET}")

        # Story text snippet
        if show_text and r.story_text:
            snippet = _truncate(r.story_text, 120)
            print(f"  {DIM}{'':>9}{snippet}{RESET}")

        print()


def generate_markdown(results: list[HNResult], title: str = "HN Security Report") -> str:
    """Generate a full markdown report string, suitable for file export."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    date_range = (
        f"{results[-1].display_date} → {results[0].display_date}"
        if results else "N/A"
    )

    lines = [
        f"# {title}",
        f"",
        f"**Generated:** {now}",
        f"**Date range:** {date_range}",
        f"**Total stories:** {len(results)}",
        f"**Total points:** {sum(r.points for r in results)}",
        f"**Total comments:** {sum(r.num_comments for r in results)}",
        f"",
        "---",
        f"",
    ]

    sorted_results = sorted(
        results,
        key=lambda r: (SEVERITY_ORDER.get(r.severity, 99), -r.points),
    )

    current_sev = None
    for r in sorted_results:
        if r.severity != current_sev:
            current_sev = r.severity
            lines.append(f"## {current_sev.upper()}")
            lines.append("")

        # Title as link
        link_target = r.url if r.url else r.hn_url
        lines.append(f"### [{r.title}]({link_target})")

        # Meta
        lines.append(f"")
        lines.append(f"- **Points:** {r.points} | **Comments:** {r.num_comments}")
        lines.append(f"- **Date:** {r.display_date} | **Author:** {r.author}")
        lines.append(f"- **Category:** {CATEGORY_NAMES.get(r.category, r.category)}")
        if r.url:
            lines.append(f"- **Source:** [{r.url}]({r.url})")
        lines.append(f"- **HN Thread:** [{r.hn_url}]({r.hn_url})")

        if r.story_text:
            snippet = r.story_text[:300]
            lines.append(f"")
            lines.append(f"> {snippet}")

        lines.append(f"")

    # Stats footer
    sev_counts: dict[str, int] = {}
    for r in results:
        sev_counts[r.severity] = sev_counts.get(r.severity, 0) + 1

    lines.append("---")
    lines.append("")
    lines.append("## Summary by Severity")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ["critical", "high", "medium", "low"]:
        count = sev_counts.get(sev, 0)
        lines.append(f"| {sev.capitalize()} | {count} |")
    lines.append(f"| **Total** | **{len(results)}** |")
    lines.append("")

    return "\n".join(lines)


def write_markdown(results: list[HNResult], path: str, title: str = "HN Security Report") -> None:
    """Write markdown report to a file."""
    md = generate_markdown(results, title)
    with open(path, "w", encoding="utf-8") as f:
        f.write(md)
    print(f"{GREEN}Report written to: {path}{RESET}")
    print(f"  {DIM}{len(md):,} chars, {md.count(chr(10)) + 1} lines{RESET}")


def write_json(results: list[HNResult], path: str) -> None:
    """Export results as JSON."""
    import json
    data = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "total": len(results),
        "results": [r.to_dict() for r in results],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"{GREEN}JSON written to: {path}{RESET}")
