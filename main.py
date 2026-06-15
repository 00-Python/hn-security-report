#!/usr/bin/env python3
"""hn-security-report — scan Hacker News for security content.

Usage:
    ./main.py -d 2026-06-01
    python3 main.py -d 2026-06-01 -o report.md
"""

import sys
from hns.cli import main

if __name__ == "__main__":
    sys.exit(main())
