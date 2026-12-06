# SPDX-License-Identifier: Apache-2.0
"""`python -m vibecheck`: the runtime command line."""

from __future__ import annotations

import argparse

from . import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vibecheck", description=__doc__)
    parser.add_argument("--version", action="version", version=f"vibecheck {__version__}")
    parser.parse_args(argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
