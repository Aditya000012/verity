"""Module execution entry point for `python -m verity`."""

import sys

from verity.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
