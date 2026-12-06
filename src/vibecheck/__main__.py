# SPDX-License-Identifier: Apache-2.0
"""`python -m vibecheck`: the runtime command line."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vibecheck", description=__doc__)
    parser.add_argument("--version", action="version", version=f"vibecheck {__version__}")
    commands = parser.add_subparsers(dest="command")
    run = commands.add_parser("run", help="run records").add_subparsers(dest="action", required=True)
    init = run.add_parser("init", help="write the run record at run_init (docs/08 section 11.13)")
    init.add_argument("--root", type=Path, required=True, help="repository root holding docs/examples")
    init.add_argument("--run-id", required=True)
    init.add_argument("--repo-commit", required=True)
    init.add_argument("--trigger", required=True, choices=["manual", "schedule", "merge", "pull_request"])
    init.add_argument("--initiator", action="append", default=[], help="a person who starts the run (repeatable)")
    init.add_argument("--plan", choices=["white_box", "black_box"], default="white_box", help="black_box: B stages are planned")
    init.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "run":
        from .runs.manifest import init_run, write_run

        record = init_run(args.root, run_id=args.run_id, repo_commit=args.repo_commit, trigger=args.trigger,
                          initiators=args.initiator, plan=args.plan)
        write_run(args.out, record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
