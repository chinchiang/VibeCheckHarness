#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that every sentence naming the CURRENT adjudication rule version names `vchlib.adjudicate.RULE_VERSION`.

The documents mention many rule versions (`05-v0.3` ... `05-v0.15`); most are history ("第十三輪外部審查，`05-v0.14`")
and must stay. Only a sentence that says the version is the current one is checked, in one of three forms:
`目前` (currently) followed within 14 characters by the version, `規則版本` directly followed by it, or "`rule_version`
是" followed by it (not 為: "`rule_version` 為 `05-v0.5`（v0.4 改變了…）" is history). In CHANGELOG.md only the 版本規則 paragraph at the top is checked (the rest of that file is
history). Those sentences went stale once (docs/02 and docs/08 kept saying `05-v0.14` after the code moved to
`05-v0.15`); this check keeps them in step.

    python tools/check_rule_version.py            # prints each stale statement, exit 1 if any
    python tools/check_rule_version.py --list     # also prints every statement it checked

Files: README.md, CHANGELOG.md (header paragraph only) and every Markdown file under docs/ except docs/evidence/
(dated review records, history by definition). The check fails when fewer than MIN_STATEMENTS statements are found, because that means the
pattern no longer matches how the documents are written, and it would pass vacuously.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

_V = r"[\"'`]?(05-v\d+\.\d+)"
STATEMENT = re.compile("|".join((
    r"目前[^。\n|;；]{0,14}?" + _V,                      # 目前為 `05-v0.15`、目前 "05-v0.15"、為目前的 `05-v0.15`
    r"規則版本\s*" + _V,                               # 裁決規則版本 `05-v0.15`
    r"rule_version`?\s*是\s*" + _V,                    # 的 `rule_version` 是 `05-v0.15`（「為」留給歷史句：`rule_version` 為 `05-v0.5`（v0.4 改變了…））
)))
CHANGELOG_STATEMENT = re.compile(r"目前：[^。\n]*?rule_version\s+(05-v\d+\.\d+)")    # CHANGELOG's 版本規則 paragraph
MIN_STATEMENTS = 8


def files(root: pathlib.Path) -> list[pathlib.Path]:
    docs = [p for p in sorted((root / "docs").rglob("*.md")) if "evidence" not in p.relative_to(root / "docs").parts]
    return [root / "README.md", root / "CHANGELOG.md", *docs]


def statements(root: pathlib.Path):
    """Yield (relative path, line number, version, line text) for every current-version statement."""
    for path in files(root):
        if not path.exists():
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            pattern = CHANGELOG_STATEMENT if path.name == "CHANGELOG.md" else STATEMENT
            for m in pattern.finditer(line):
                yield path.relative_to(root).as_posix(), n, next(g for g in m.groups() if g), line.strip()


def check(root: pathlib.Path, expected: str) -> tuple[list[str], int]:
    found = list(statements(root))
    problems = [f"{rel}:{n}: names {ver}, RULE_VERSION is {expected}: {text[:100]}" for rel, n, ver, text in found if ver != expected]
    if len(found) < MIN_STATEMENTS:
        problems.append(f"only {len(found)} current-version statements found (need {MIN_STATEMENTS}): the pattern no longer matches the documents")
    return problems, len(found)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--list", action="store_true", help="print every statement that was checked")
    args = ap.parse_args(argv)
    from vchlib.adjudicate import RULE_VERSION
    root = pathlib.Path(args.root)
    if args.list:
        for rel, n, ver, text in statements(root):
            print(f"  {rel}:{n}: {ver}  {text[:90]}")
    problems, count = check(root, RULE_VERSION)
    for p in problems:
        print(p)
    print(f"rule version {RULE_VERSION}: {count} statement(s) checked, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
