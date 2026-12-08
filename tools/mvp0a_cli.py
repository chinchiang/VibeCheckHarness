#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""VibeCheck Harness local MVP-0a entry point."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from vchlib.mvp0a import ScanRequest, scan


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, prog="vibecheck-mvp0a")
    commands = parser.add_subparsers(dest="command", required=True)
    group = commands.add_parser("mvp0a")
    modes = group.add_subparsers(dest="mode", required=True)
    cli = modes.add_parser("scan", help="執行離線檢查")
    web = modes.add_parser("web", help="啟動本機網頁")
    for mode in (cli, web):
        for option in ("dir", "repo", "out"):
            mode.add_argument(f"--{option}", type=Path, required=True)
        mode.add_argument("--commit", required=True)
        mode.add_argument("--package-snapshot", type=Path)
        mode.add_argument("--advisory-snapshot", type=Path)
        mode.add_argument("--build-provenance")
    cli.add_argument("--json", action="store_true")
    web.add_argument("--no-open", action="store_true", help="只印出本機網址")
    args = parser.parse_args(argv)
    request = ScanRequest(args.dir, args.repo, args.commit, args.out, args.package_snapshot,
                          args.advisory_snapshot, args.build_provenance)
    if args.mode == "web":
        from vchlib.mvp0a_web import serve

        return serve(request, open_browser=not args.no_open)
    outcome = scan(request)
    if args.json:
        print(json.dumps(outcome.status, ensure_ascii=True))
    elif outcome.directory is None:
        print(f"檢查結果 {outcome.status['status']}（{outcome.status['reason']}）")
    else:
        print(f"檢查結果 {outcome.status['status']}，{outcome.status['finding_count']} 項發現")
        print(f"產物目錄 {outcome.directory}")
    return outcome.code


if __name__ == "__main__":
    raise SystemExit(main())
