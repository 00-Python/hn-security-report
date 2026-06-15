# HN Security Report

Scan Hacker News for security-related content in any timeframe. Queries the [HN Algolia API](https://hn.algolia.com/api) with 6 keyword groups covering vulnerabilities, exploits, breaches, disclosure research, infrastructure security, and broad catch-all terms. Deduplicates, classifies by severity (critical/high/medium/low), and generates terminal and markdown reports.

**Zero dependencies** — stdlib only.

## Quick Start

```bash
# Last 7 days (default)
python main.py

# Specific date range
python main.py -s 2026-06-01 -e 2026-06-14

# Since a date (shorthand)
python main.py -d 2026-06-01

# Write markdown report
python main.py -d 2026-06-01 -o report.md

# Export JSON
python main.py -d 2026-06-01 -o results.json --json

# Only stories with 10+ points
python main.py -d 2026-06-01 -m 10

# Enrich with live HN comment counts
python main.py -d 2026-06-01 --enrich

# Show story text snippets in terminal
python main.py -d 2026-06-01 --text
```

## How It Works

1. **Query groups** — 6 keyword batches targeting different security domains:
   - `cve-vuln`: CVE IDs, vulnerability types, exploit classes
   - `exploit-attack`: Active exploitation, PoCs, attack techniques
   - `breach-threat`: Data breaches, ransomware, threat actors
   - `disclosure-research`: Bug bounties, responsible disclosure, security research
   - `infra-network`: Network attacks, protocol vulnerabilities, server CVEs
   - `broad-catch`: General infosec/cybersecurity stories

2. **Deduplication** — merged by HN object ID across all query groups

3. **Classification** — per-result severity (critical/high/medium/low) and category based on keyword matching in title + story text

4. **Report** — terminal output grouped by severity, plus optional markdown/JSON export

## Options

| Flag | Description |
|------|-------------|
| `-s, --start DATE` | Start date (YYYY-MM-DD). Default: 7 days ago |
| `-e, --end DATE` | End date (YYYY-MM-DD). Default: today |
| `-d, --since DATE` | Shorthand: set start, end = today |
| `-o, --output PATH` | Write report to file (.md or .json) |
| `--json` | Force JSON output format |
| `-m, --min-points N` | Minimum HN points (default: 1) |
| `--max N` | Max total results (default: 2000) |
| `--max-show N` | Max stories in terminal (default: 50) |
| `--enrich` | Fetch live comment counts from HN API |
| `--text` | Show story text snippets in terminal |
| `-q, --quiet` | Suppress progress logging |
| `--summary-only` | Only print summary, skip story list |

## API Limits

Uses the public [HN Algolia Search API](https://hn.algolia.com/api). Be polite — the scanner has built-in 600ms delays between requests. A full 7-day scan makes ~30 API calls (6 query groups × up to 5 pages each).

For enrichment (`--enrich`), it hits the [HN Firebase API](https://github.com/HackerNews/API) once per result (50ms delay between requests).

## Project Structure

```
hn-security-report/
├── main.py              # Entry point: python main.py
├── hns/
│   ├── __init__.py
│   ├── __main__.py      # Entry point: python -m hns
│   ├── cli.py           # Argparse CLI
│   ├── scanner.py       # Core search + dedup logic
│   ├── keywords.py      # Query groups + severity classification
│   └── report.py        # Terminal + markdown report formatting
├── README.md
├── requirements.txt     # Empty (stdlib only)
└── .gitignore
```
