"""Module entry point for `python -m agy_monitor`."""

from __future__ import annotations

import sys

from agy_monitor.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
