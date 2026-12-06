#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the Pydantic models in src/vibecheck/models/_generated from docs/schemas (docs/08 section 3; #97).

    python tools/generate_models.py           # rewrite the generated package
    python tools/generate_models.py --check   # exit 1 if the committed package differs from a fresh generation

Only the top-level docs/schemas/*.schema.json files are inputs (not examples/ or vendor/). The generator and its options
are pinned in requirements-dev.txt and pyproject.toml [tool.datamodel-codegen]. Never edit the generated files by hand.
"""

from __future__ import annotations

import argparse
import filecmp
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "docs" / "schemas"
TARGET = ROOT / "src" / "vibecheck" / "models" / "_generated"


def generate(out: pathlib.Path) -> None:
    with tempfile.TemporaryDirectory(prefix="vch-schemas-") as tmp:
        inputs = pathlib.Path(tmp) / "schemas"     # a fixed name: the generator writes it into the file headers
        inputs.mkdir()
        for schema in sorted(SCHEMAS.glob("*.schema.json")):
            shutil.copyfile(schema, inputs / schema.name)
        # run from the repo root so the generator reads pyproject.toml [tool.datamodel-codegen]
        subprocess.run([sys.executable, "-m", "datamodel_code_generator", "--input", str(inputs), "--output", str(out)],
                       cwd=ROOT, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def _text(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def differences(fresh: pathlib.Path, committed: pathlib.Path) -> list[str]:
    names = {p.name for p in fresh.glob("*.py")} | {p.name for p in committed.glob("*.py")}
    out = []
    for name in sorted(names):
        a, b = fresh / name, committed / name
        if not a.exists() or not b.exists() or (not filecmp.cmp(a, b, shallow=False) and _text(a) != _text(b)):
            out.append(name)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="compare with the committed package instead of rewriting it")
    args = ap.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="vch-models-") as tmp:
        fresh = pathlib.Path(tmp) / "_generated"
        generate(fresh)
        if args.check:
            changed = differences(fresh, TARGET)
            if changed:
                print(f"{TARGET.relative_to(ROOT)} is stale; run python tools/generate_models.py ({', '.join(changed)})")
                return 1
            print(f"{TARGET.relative_to(ROOT)}: up to date ({len(list(fresh.glob('*.py')))} files)")
            return 0
        if TARGET.exists():
            shutil.rmtree(TARGET)
        shutil.copytree(fresh, TARGET)
        print(f"wrote {TARGET.relative_to(ROOT)} ({len(list(TARGET.glob('*.py')))} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
