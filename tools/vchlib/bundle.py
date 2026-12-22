# SPDX-License-Identifier: Apache-2.0
"""Load every schema, example instance and configuration file of the design repo.

Layout:
  docs/schemas/*.schema.json                      schemas (JSON Schema 2020-12)
  docs/schemas/examples/<schema>.<name>.example.json   example instances (kind = text before the first '.')
  docs/schemas/examples/<schema>.<name>.example.jsonl  one instance per line (audit log)
  docs/examples/*.yaml                            configuration examples (kind from YAML_KINDS)

All YAML is read with the strict JSON-compatible loader (yamlstrict) and all JSON / JSONL with
the strict JSON loader (jsonstrict: duplicate keys and NaN/Infinity rejected): signed and
hash-chained documents must be, and the other files have no reason not to be.
"""
from __future__ import annotations

import copy
import json
import pathlib
from dataclasses import dataclass, field
from typing import Any

from . import jsonstrict, yamlstrict

YAML_KINDS = {
    "toolkit.yaml": "toolkit-config",
    "key-registry.yaml": "key-registry",
    "tools.yaml": "tool-registry",
    "licenses.yaml": "licenses",
    "engagement.yaml": "engagement",
    "roe.yaml": "roe",
    "agents.yaml": "agent-registry",
    "models.yaml": "model-registry",
    "seed-manifest.yaml": "seed-manifest",
    "crosswalk.yaml": "crosswalk",
    "invariants.yaml": "invariants",
    "calibration.yaml": "calibration",
}
SIGNED_YAML = {"key-registry.yaml", "engagement.yaml", "roe.yaml"}
# #252: the ROEs earlier G0b decisions read, kept by the runtime by their content hash (<hex>.yaml) beside roe.yaml. A run
# resumed under a newly signed ROE has gate records written under the one before; each is checked against its own ROE.
ROE_ARCHIVE = "roe-archive"


@dataclass
class Doc:
    path: str                 # repo-relative, forward slashes
    kind: str                 # schema name
    data: Any                 # dict, or list of dicts for .jsonl
    text: str | None = None   # original text (YAML / JSON)
    load_error: str | None = None

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]


@dataclass
class Bundle:
    root: pathlib.Path
    schemas: dict[str, dict] = field(default_factory=dict)
    docs: list[Doc] = field(default_factory=list)
    requirements_txt: str | None = None
    variant: str | None = None            # BL-60: the overlay applied by load_variant (None: the main bundle)

    def by_kind(self, kind: str) -> list[Doc]:
        return [d for d in self.docs if d.kind == kind and d.data is not None]

    def one(self, kind: str) -> Doc | None:
        docs = self.by_kind(kind)
        return docs[0] if docs else None

    def data(self, kind: str):
        d = self.one(kind)
        return None if d is None else d.data

    def current_roe(self) -> Doc | None:
        """roe.yaml itself, never one of the archived ROEs (which are of kind roe too)."""
        return next((d for d in self.by_kind("roe") if not is_archived_roe(d.path)), None)

    def archived_roes(self) -> list[Doc]:
        return [d for d in self.by_kind("roe") if is_archived_roe(d.path)]

    def doc(self, path_suffix: str) -> Doc | None:
        """The document whose path is `path_suffix` or ends with "/" + it. v0.5 (review 2026-10-25 §4.3): an empty
        or non-string reference (e.g. seed_manifest_ref "") matches nothing; v0.4 matched the first document."""
        if not isinstance(path_suffix, str) or not path_suffix.strip("/"):
            return None
        for d in self.docs:
            if d.path == path_suffix or d.path.endswith("/" + path_suffix.lstrip("/")):
                return d
        return None

    def items(self, kind: str) -> list[dict]:
        """All instances of a kind (jsonl files contribute one item per line)."""
        out = []
        for d in self.by_kind(kind):
            out.extend(d.data if isinstance(d.data, list) else [d.data])
        return out

    def clone(self) -> "Bundle":
        return copy.deepcopy(self)


def is_archived_roe(path: str) -> bool:
    return pathlib.PurePosixPath(path).parent.name == ROE_ARCHIVE


def _rel(root: pathlib.Path, p: pathlib.Path) -> str:
    return p.relative_to(root).as_posix()


def read_jsonl_lines(text: str) -> list[str]:
    """Lines without the terminator; tolerant of CRLF checkouts (the chain hashes LF-free bytes)."""
    return [ln.rstrip("\r") for ln in text.split("\n") if ln.strip() != ""]


def _parse_json(text: str, jsonl: bool):
    if jsonl:
        return [jsonstrict.loads(ln) for ln in read_jsonl_lines(text)]
    return jsonstrict.loads(text)


def _json_doc(path: str, kind: str, text: str, jsonl: bool = False) -> Doc:
    """Strict JSON(L) load; a failure keeps the text and records load_error (data None)."""
    label = "JSONL" if jsonl else "JSON"
    try:
        return Doc(path, kind, _parse_json(text, jsonl), text)
    except jsonstrict.StrictJSONError as exc:
        return Doc(path, kind, None, text, f"strict {label}: {exc}")
    except json.JSONDecodeError as exc:
        return Doc(path, kind, None, text, f"{label}: {exc}")


CONFIG_DIR = ("docs", "examples")          # where the configuration YAML files of a bundle live, relative to its root


def config_ref_exists(root: pathlib.Path, ref: object) -> bool:
    """True when a file reference written in toolkit.yaml (key_registry.location, tool_registry_ref) names an existing file.

    A reference is read relative to the bundle root (the repository layout: docs/examples/tools.yaml) or, failing that,
    relative to the directory of toolkit.yaml itself (what `vibecheck init` writes by default: tools.yaml). The second
    reading is the one the runtime and `vibecheck doctor` use; it never leaves the bundle root.
    """
    if not isinstance(ref, str) or not ref:
        return False
    if (root / ref).exists():
        return True
    beside = root.joinpath(*CONFIG_DIR, ref)
    try:
        beside.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return beside.is_file()


def load_bundle(root: pathlib.Path) -> Bundle:
    root = pathlib.Path(root)
    b = Bundle(root=root)
    sdir = root / "docs" / "schemas"
    for p in sorted(sdir.glob("*.schema.json")):
        d = _json_doc(_rel(root, p), "schema-file", p.read_text(encoding="utf-8"))
        if d.load_error:
            b.docs.append(d)       # reported by g_schemas; the schema itself is unusable
        else:
            b.schemas[p.name.removesuffix(".schema.json")] = d.data
    for p in sorted((sdir / "examples").glob("*.example.json")):
        text = p.read_text(encoding="utf-8")
        kind = p.name.split(".")[0]
        b.docs.append(_json_doc(_rel(root, p), kind, text))
    for p in sorted((sdir / "examples").glob("*.example.jsonl")):
        text = p.read_text(encoding="utf-8")
        kind = p.name.split(".")[0]
        b.docs.append(_json_doc(_rel(root, p), kind, text, jsonl=True))
    cdir = root.joinpath(*CONFIG_DIR)
    for p in sorted(cdir.glob("*.yaml")):
        text = p.read_text(encoding="utf-8")
        ykind = YAML_KINDS.get(p.name)
        if ykind is None:
            b.docs.append(Doc(_rel(root, p), "unknown", None, text, "no schema mapping for this YAML file"))
            continue
        try:
            b.docs.append(Doc(_rel(root, p), ykind, yamlstrict.load(text), text))
        except yamlstrict.StrictYAMLError as exc:
            b.docs.append(Doc(_rel(root, p), ykind, None, text, f"strict YAML: {exc}"))
    for p in sorted((cdir / ROE_ARCHIVE).glob("*.yaml")):
        text = p.read_text(encoding="utf-8")
        try:
            b.docs.append(Doc(_rel(root, p), "roe", yamlstrict.load(text), text))
        except yamlstrict.StrictYAMLError as exc:
            b.docs.append(Doc(_rel(root, p), "roe", None, text, f"strict YAML: {exc}"))
    req = root / "requirements.txt"
    if req.exists():
        b.requirements_txt = req.read_text(encoding="utf-8")
    return b


VARIANTS = pathlib.Path("docs") / "examples" / "variants"


def _doc_from_file(p: pathlib.Path, rel: str) -> Doc | None:
    """A document of the bundle from one file, kind decided by its name as in load_bundle (None: not a bundle file)."""
    text = p.read_text(encoding="utf-8")
    if p.name.endswith(".example.json"):
        return _json_doc(rel, p.name.split(".")[0], text)
    if p.name.endswith(".example.jsonl"):
        return _json_doc(rel, p.name.split(".")[0], text, jsonl=True)
    if p.name.endswith(".yaml"):
        kind = YAML_KINDS.get(p.name)
        if kind is None:
            return Doc(rel, "unknown", None, text, "no schema mapping for this YAML file")
        try:
            return Doc(rel, kind, yamlstrict.load(text), text)
        except yamlstrict.StrictYAMLError as exc:
            return Doc(rel, kind, None, text, f"strict YAML: {exc}")
    return None


def variant_names(root: pathlib.Path) -> list[str]:
    vdir = pathlib.Path(root) / VARIANTS
    return sorted(p.name for p in vdir.iterdir() if p.is_dir()) if vdir.is_dir() else []


def load_variant(root: pathlib.Path, name: str) -> Bundle:
    """BL-60: a variant bundle is the main example bundle with an overlay applied. The overlay directory
    docs/examples/variants/<name>/ mirrors repo paths (docs/schemas/examples/..., docs/examples/...): a file there replaces
    the main bundle's file of the same path or adds a new one, and removed.txt lists main-bundle paths the variant drops.
    Documents keep their repo paths, so lookups by file name work the same as on the main bundle."""
    root = pathlib.Path(root)
    vdir = root / VARIANTS / name
    if not vdir.is_dir():
        raise ValueError(f"no variant bundle {name!r} under {VARIANTS}")
    b = load_bundle(root)
    removed_file = vdir / "removed.txt"
    removed = {ln.strip() for ln in removed_file.read_text(encoding="utf-8").splitlines()
               if ln.strip() and not ln.startswith("#")} if removed_file.exists() else set()
    by_path = {d.path: i for i, d in enumerate(b.docs)}
    for p in sorted((vdir / "docs").rglob("*")) if (vdir / "docs").is_dir() else []:
        if not p.is_file():
            continue
        rel = p.relative_to(vdir).as_posix()
        d = _doc_from_file(p, rel)
        if d is None:
            continue
        if rel in by_path:
            b.docs[by_path[rel]] = d
        else:
            b.docs.append(d)
    b.docs = [d for d in b.docs if d.path not in removed]
    # the main loader's order: JSON examples, then JSONL, then YAML, each by file name (first-match lookups depend on it)
    b.docs.sort(key=lambda d: ({".json": 0, ".jsonl": 1}.get(pathlib.PurePosixPath(d.path).suffix, 2), d.path))
    b.variant = name
    return b


def reload_yaml(doc: Doc, text: str) -> None:
    """Replace a YAML document's text (tests use this to inject e.g. duplicate keys)."""
    doc.text = text
    try:
        doc.data = yamlstrict.load(text)
        doc.load_error = None
    except yamlstrict.StrictYAMLError as exc:
        doc.data = None
        doc.load_error = f"strict YAML: {exc}"


def reload_json(doc: Doc, text: str) -> None:
    """Replace a JSON / JSONL document's text (tests use this to inject e.g. duplicate keys)."""
    new = _json_doc(doc.path, doc.kind, text, jsonl=doc.path.endswith(".jsonl"))
    doc.text, doc.data, doc.load_error = new.text, new.data, new.load_error


# ---------------------------------------------------------------- writer serialization (moved from tools/sign_examples.py, PR-C1)
def dump_json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"


def dump_jsonl(events) -> str:
    return "".join(json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n" for e in events)


def load_events(text: str) -> list:
    """Audit JSONL -> events, split exactly like read_jsonl_lines (on "\n" only).

    str.splitlines() would also split on U+2028 / U+2029 / U+0085 etc., which dump_jsonl writes
    raw (ensure_ascii=False) inside string values, so the writer and the reader would disagree.
    """
    return [jsonstrict.loads(ln) for ln in read_jsonl_lines(text)]
