"""hn-security-report — scan Hacker News for security content.

Usage:
    python main.py [options]
    python -m hns [options]
"""

from hns.cli import main
import sys

if __name__ == "__main__":
    sys.exit(main())
