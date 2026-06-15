"""Allow running as: python -m hns"""

from .cli import main as _main
import sys

if __name__ == "__main__":
    sys.exit(_main())
