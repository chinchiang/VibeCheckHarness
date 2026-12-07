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
    init.add_argument("--plan", choices=["white_box", "black_box"], default="white_box", help="black_box: B stages are planned")
    init.add_argument("--out", type=Path, required=True)
    init.add_argument("--audit-log", type=Path, help="also start the run's audit log: run_created and its first anchor")
    init.add_argument("--z3-key", type=Path, help="PEM of the Z3 executor key that countersigns anchors (with --audit-log)")
    init.add_argument("--allow-test-keys", action="store_true",
                      help="accept a published TEST ONLY key as --z3-key (tests and demos only: such an anchor proves nothing)")
    init.add_argument("--anchor-counter", type=int, help="the engagement's next Z3 anchor number (with --audit-log)")
    init.add_argument("--at", help="ISO 8601 time of run_created (with --audit-log; default: now)")
    args = parser.parse_args(argv)
    if args.command == "run":
        from .runs.manifest import init_run, write_run

        record = init_run(args.root, run_id=args.run_id, repo_commit=args.repo_commit, trigger=args.trigger, plan=args.plan)
        if args.audit_log is not None:
            if args.z3_key is None or args.anchor_counter is None:
                parser.error("--audit-log needs --z3-key and --anchor-counter")
            from datetime import datetime, timezone

            from .audit import AuditWriter
            from .keys.crypto import load_private_pem
            from .keys.registry import test_only_private_name
            from .runs.manifest import start_audit_log

            z3_key = load_private_pem(args.z3_key)
            test_name = None if args.allow_test_keys else test_only_private_name(z3_key)
            if test_name is not None:
                parser.error(f"--z3-key is the published TEST ONLY key {test_name!r}: anyone can sign with it "
                             "(--allow-test-keys for tests and demos)")
            at = args.at or datetime.now(timezone.utc).isoformat(timespec="seconds")
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            start_audit_log(writer, record, at=at, anchor_counter=args.anchor_counter, key=z3_key)
        write_run(args.out, record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
