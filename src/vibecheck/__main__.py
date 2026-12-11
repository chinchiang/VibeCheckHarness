# SPDX-License-Identifier: Apache-2.0
"""`python -m vibecheck`: the runtime command line."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__

PASSPHRASE_ENV = "VIBECHECK_KEY_PASSPHRASE"
CONFIG_DIR = "docs/examples"


def load_key(path: Path, parser: argparse.ArgumentParser) -> tuple[Any, bool]:
    """Load a private key PEM; the second value says whether the file was encrypted. An encrypted one takes its passphrase from the terminal, or from VIBECHECK_KEY_PASSPHRASE
    when nobody is there to type it; never from the command line, which other processes can read."""
    from .keys.crypto import KeyPassphraseRequired, load_private_pem

    try:
        try:
            key = load_private_pem(path)
        except KeyPassphraseRequired:
            passphrase = os.environ.get(PASSPHRASE_ENV) or (getpass.getpass(f"Passphrase for {path}: ") if sys.stdin.isatty() else "")
            if not passphrase:
                parser.error(f"{path} is encrypted: type its passphrase at a terminal, or set {PASSPHRASE_ENV}")
            return load_private_pem(path, passphrase.encode("utf-8")), True
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return key, False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vibecheck", description=__doc__)
    parser.add_argument("--version", action="version", version=f"vibecheck {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="run records").add_subparsers(dest="action", required=True)
    init = run.add_parser("init", help="write the run record at run_init (docs/08 section 11.13)")
    init.add_argument("--root", type=Path, required=True, help="directory the run's paths are relative to (the repository root)")
    init.add_argument("--config-dir", default=CONFIG_DIR,
                      help=f"configuration directory, relative to --root and inside it (default: {CONFIG_DIR})")
    init.add_argument("--run-id", required=True)
    init.add_argument("--repo-commit", required=True)
    init.add_argument("--trigger", required=True, choices=["manual", "schedule", "merge", "pull_request"])
    init.add_argument("--plan", choices=["white_box", "black_box"], default="white_box", help="black_box: B stages are planned")
    init.add_argument("--out", type=Path, required=True)
    init.add_argument("--audit-log", type=Path, help="also start the run's audit log: run_created and its first anchor")
    init.add_argument("--z3-key", type=Path,
                      help="PEM of the Z3 executor key that countersigns anchors (with --audit-log); the passphrase of an "
                           f"encrypted key is asked for at the terminal, or read from {PASSPHRASE_ENV}")
    init.add_argument("--allow-test-keys", action="store_true",
                      help="accept a published TEST ONLY key as --z3-key (tests and demos only: such an anchor proves nothing)")
    init.add_argument("--anchor-state", type=Path,
                      help="the local countersigner's state file: it numbers the engagement's anchors and is kept between "
                           "runs (with --audit-log)")
    init.add_argument("--at", help="ISO 8601 time of run_created (with --audit-log; default: now)")

    wb = run.add_parser("whitebox", help="run an end-to-end deterministic white-box run without LLMs (#130)")
    wb.add_argument("--root", type=Path, required=True, help="bundle repository root")
    wb.add_argument("--config-dir", default=CONFIG_DIR, help=f"configuration directory under --root (default: {CONFIG_DIR})")
    wb.add_argument("--target", type=Path, required=True, help="target application snapshot directory")
    wb.add_argument("--run-id", required=True)
    wb.add_argument("--repo-commit", required=True)
    wb.add_argument("--trigger", required=True, choices=["manual", "schedule", "merge", "pull_request"])
    wb.add_argument("--invariants", required=True, help="invariants.yaml path relative to --root")
    wb.add_argument("--out-dir", type=Path, required=True, help="output directory inside --root for run artefacts")
    wb.add_argument("--z3-key", type=Path, required=True)
    wb.add_argument("--anchor-state", type=Path, required=True)
    wb.add_argument("--claimant", required=True, help="person_id:role:key_pem of the run claimant")
    wb.add_argument("--approver", action="append", required=True, help="person_id:role:key_pem of a G1 approver (repeatable)")
    wb.add_argument("--hmac-key-file", type=Path, required=True, help="file containing >=32 bytes of W0 HMAC key")
    wb.add_argument("--hmac-key-ref", default="local://runs/redaction-hmac")
    wb.add_argument("--package-snapshot", type=Path, default=None)
    wb.add_argument("--advisory-snapshot", type=Path, default=None)
    wb.add_argument("--build-provenance", default=None)
    wb.add_argument("--report-id", default=None)
    wb.add_argument("--at", help="ISO 8601 timestamp (default: now)")
    wb.add_argument("--allow-test-keys", action="store_true")

    claim = run.add_parser("claim", help="claim a run as an initiator (docs/02 section 1.5; #145)")
    claim.add_argument("--run", dest="run_path", type=Path, required=True, help="path to the run record JSON")
    claim.add_argument("--audit-log", type=Path, required=True)
    claim.add_argument("--z3-key", type=Path, required=True)
    claim.add_argument("--anchor-state", type=Path, required=True)
    claim.add_argument("--claimant", required=True, help="person_id:role:key_pem")
    claim.add_argument("--at", help="ISO 8601 timestamp (default: now)")
    claim.add_argument("--allow-test-keys", action="store_true")

    gate = commands.add_parser("gate", help="gate operations (list, verify G0a, approve G1; #145)").add_subparsers(dest="action", required=True)
    g_list = gate.add_parser("list", help="list recorded and pending gates of a run")
    g_list.add_argument("--run", dest="run_path", type=Path, required=True)
    g_list.add_argument("--json", dest="as_json", action="store_true")

    g_ver = gate.add_parser("verify", help="verify G0a on a run's engagement")
    g_ver.add_argument("--root", type=Path, required=True)
    g_ver.add_argument("--run", dest="run_path", type=Path, required=True)
    g_ver.add_argument("--audit-log", type=Path, required=True)
    g_ver.add_argument("--z3-key", type=Path, required=True)
    g_ver.add_argument("--anchor-state", type=Path, required=True)
    g_ver.add_argument("--gate-record-id", required=True)
    g_ver.add_argument("--out", type=Path, required=True, help="output path for the G0a gate-record JSON")
    g_ver.add_argument("--at", help="ISO 8601 timestamp (default: now)")
    g_ver.add_argument("--allow-test-keys", action="store_true")

    g_app = gate.add_parser("approve", help="decide G1 on invariants (with optional BL-84 --decisions file)")
    g_app.add_argument("--root", type=Path, required=True)
    g_app.add_argument("--run", dest="run_path", type=Path, required=True)
    g_app.add_argument("--audit-log", type=Path, required=True)
    g_app.add_argument("--z3-key", type=Path, required=True)
    g_app.add_argument("--anchor-state", type=Path, required=True)
    g_app.add_argument("--invariants", required=True, help="invariants.yaml path relative to --root")
    g_app.add_argument("--gate-record-id", required=True)
    g_app.add_argument("--approver", action="append", required=True, help="person_id:role:key_pem (repeatable)")
    g_app.add_argument("--decisions", type=Path, default=None, help="optional decisions.yaml/json file (BL-84)")
    g_app.add_argument("--out", type=Path, required=True, help="output path for the G1 gate-record JSON")
    g_app.add_argument("--at", help="ISO 8601 timestamp (default: now)")
    g_app.add_argument("--allow-test-keys", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "run" and args.action in ("init", "whitebox"):
        from .runs.manifest import config_path

        try:
            config_path(args.root, args.config_dir)
        except ValueError as exc:
            parser.error(f"--config-dir: {exc}")
    if args.command == "run" and args.action == "init":
        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, Z3Unavailable
        from .keys.registry import parse_dt
        from .keys.yamlstrict import StrictYAMLError
        from .models import RecordInvalid
        from .runs.manifest import init_run, write_run
        if args.audit_log is None and any(v for v in (args.z3_key, args.anchor_state, args.allow_test_keys, args.at)):
            parser.error("--z3-key, --anchor-state, --allow-test-keys and --at require --audit-log")
        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")
        try:
            record = init_run(args.root, run_id=args.run_id, repo_commit=args.repo_commit, trigger=args.trigger, plan=args.plan,
                              config_dir=args.config_dir)
            if args.audit_log is not None:
                if args.z3_key is None or args.anchor_state is None:
                    parser.error("--audit-log needs --z3-key and --anchor-state")
                from datetime import datetime, timezone

                from .audit import AuditWriter, LocalCountersigner
                from .keys.registry import test_only_private_name
                from .runs.manifest import start_audit_log

                z3_key, encrypted = load_key(args.z3_key, parser)
                test_name = None if args.allow_test_keys else test_only_private_name(z3_key)
                if test_name is not None:
                    parser.error(f"--z3-key is the published TEST ONLY key {test_name!r}: anyone can sign with it "
                                 "(--allow-test-keys for tests and demos)")
                if not encrypted and test_only_private_name(z3_key) is None:
                    print(f"warning: {args.z3_key} is not encrypted; docs/08 section 11.20 expects a passphrase-encrypted key file",
                          file=sys.stderr)
                at = args.at or datetime.now(timezone.utc).isoformat(timespec="seconds")
                writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                     data_class=record["data_class"])
                start_audit_log(writer, record, at=at, countersigner=LocalCountersigner(args.anchor_state, z3_key),
                                allow_test_keys=args.allow_test_keys)
            write_run(args.out, record)
        except (StrictYAMLError, RecordInvalid) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except AuditConflict as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 7
        except AnchorRejected as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except (AuditUnavailable, Z3Unavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
    elif args.command == "run" and args.action == "whitebox":
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, LocalCountersigner, Z3Unavailable
        from .gates import Approver
        from .keys.registry import parse_dt, test_only_private_name
        from .keys.yamlstrict import StrictYAMLError
        from .models import RecordInvalid
        from .runs.whitebox import run_whitebox

        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")

        def _parse_actor_key(spec: str, flag: str) -> tuple[str, str, Any]:
            parts = spec.split(":", 2)
            if len(parts) != 3 or not all(parts):
                parser.error(f"{flag} must be person_id:role:key_pem")
            loaded, _ = load_key(Path(parts[2]), parser)
            return parts[0], parts[1], loaded

        try:
            z3_key, _ = load_key(args.z3_key, parser)
            if not args.allow_test_keys and test_only_private_name(z3_key) is not None:
                parser.error("--z3-key is a published TEST ONLY key (--allow-test-keys for tests and demos)")
            claim_id, claim_role, claim_key = _parse_actor_key(args.claimant, "--claimant")
            approvers = [Approver(*_parse_actor_key(spec, "--approver")) for spec in args.approver]
            hmac_key = args.hmac_key_file.read_bytes()
            at = args.at or datetime.now(timezone.utc).isoformat(timespec="seconds")
            at_dt = datetime.fromisoformat(at.replace("Z", "+00:00"))
            try:
                import importlib

                w0_mod = importlib.import_module("vchlib.w0_inventory")
                w1_mod = importlib.import_module("vchlib.w1_toolresults")
                sarif_mod = importlib.import_module("vchlib.sarif")
            except ImportError as exc:
                print(f"vibecheck: W0/W1 scanner backend unavailable: {exc}", file=sys.stderr)
                return 9

            def _scan_w0(rec: dict[str, Any]) -> Any:
                return w0_mod.scan_inventory(
                    args.target, run_id=rec["run_id"], repo_commit=rec["repo_commit"],
                    generated_at=at_dt, hmac_key=hmac_key, hmac_key_ref=args.hmac_key_ref,
                    build_provenance=args.build_provenance,
                )

            def _scan_w1(inv_result: Any) -> tuple[Any, Any]:
                rep = w1_mod.run_w1(
                    args.target, inventory=inv_result,
                    package_snapshot=args.package_snapshot, advisory_snapshot=args.advisory_snapshot,
                    build_provenance=args.build_provenance, hmac_key=hmac_key,
                )
                return sarif_mod.export_sarif(rep).results, rep.gaps

            run_whitebox(
                args.root, out_dir=args.out_dir, run_id=args.run_id, repo_commit=args.repo_commit,
                trigger=args.trigger, invariants=args.invariants, at=at,
                claimant_id=claim_id, claimant_role=claim_role, claimant_key=claim_key,
                approvers=approvers, countersigner=LocalCountersigner(args.anchor_state, z3_key),
                scan_w0=_scan_w0, scan_w1=_scan_w1, config_dir=args.config_dir,
                report_id=args.report_id, allow_test_keys=args.allow_test_keys,
            )
        except (StrictYAMLError, RecordInvalid, ValueError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except AuditConflict as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 7
        except AnchorRejected as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except (AuditUnavailable, Z3Unavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
    elif args.command == "run" and args.action == "claim":
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .keys import jsonstrict
        from .keys.registry import parse_dt
        from .models import RecordInvalid
        from .runs.claim import claim_run
        from .runs.manifest import write_run

        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")
        parts = args.claimant.split(":", 2)
        if len(parts) != 3 or not all(parts):
            parser.error("--claimant must be person_id:role:key_pem")
        claim_id, claim_role, claim_key_path = parts[0], parts[1], Path(parts[2])
        try:
            z3_key, _ = load_key(args.z3_key, parser)
            claim_key, _ = load_key(claim_key_path, parser)
            record = jsonstrict.loads(args.run_path.read_text(encoding="utf-8"))
            at = args.at or datetime.now(timezone.utc).isoformat(timespec="seconds")
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            claim_run(writer, record, person_id=claim_id, role=claim_role, key=claim_key, at=at,
                      countersigner=LocalCountersigner(args.anchor_state, z3_key), allow_test_keys=args.allow_test_keys)
            write_run(args.run_path, record)
        except (RecordInvalid, ValueError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except AuditConflict as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 7
        except AnchorRejected as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except (AuditUnavailable, Z3Unavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
    elif args.command == "gate" and args.action == "list":
        import json

        from .keys import jsonstrict

        try:
            record = jsonstrict.loads(args.run_path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except ValueError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        recorded = list(record.get("gate_records") or [])
        pending = [ref["expected_node"] for ref in (record.get("config_refs") or {}).values()
                   if isinstance(ref, dict) and ref.get("state") == "pending"]
        if args.as_json:
            print(json.dumps({"run_id": record["run_id"], "recorded": recorded, "pending": pending}, ensure_ascii=False))
        else:
            for g in recorded:
                print(f"{g['gate']} {g['gate_record_id']} {g['outcome']}")
            for p in pending:
                print(f"{p} PENDING")
    elif args.command == "gate" and args.action in ("verify", "approve"):
        import json
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .gates import Approver, decide_g1, verify_g0a
        from .keys import jsonstrict, yamlstrict
        from .keys.registry import parse_dt
        from .keys.yamlstrict import StrictYAMLError
        from .models import RecordInvalid
        from .runs.atomic import write_text_atomic
        from .runs.manifest import write_run

        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")
        try:
            z3_key, _ = load_key(args.z3_key, parser)
            record = jsonstrict.loads(args.run_path.read_text(encoding="utf-8"))
            at = args.at or datetime.now(timezone.utc).isoformat(timespec="seconds")
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            z3 = LocalCountersigner(args.anchor_state, z3_key)
            if args.action == "verify":
                gate_rec = verify_g0a(args.root, writer, record, gate_record_id=args.gate_record_id, opened_at=at, at=at,
                                      countersigner=z3, allow_test_keys=args.allow_test_keys)
            else:
                approvers = []
                for spec in args.approver:
                    parts = spec.split(":", 2)
                    if len(parts) != 3 or not all(parts):
                        parser.error("--approver must be person_id:role:key_pem")
                    ak, _ = load_key(Path(parts[2]), parser)
                    approvers.append(Approver(parts[0], parts[1], ak))
                dec_doc = yamlstrict.load(args.decisions.read_text(encoding="utf-8")) if args.decisions is not None else None
                gate_rec = decide_g1(args.root, writer, record, invariants=args.invariants, approvers=approvers,
                                     gate_record_id=args.gate_record_id, opened_at=at, at=at, countersigner=z3,
                                     allow_test_keys=args.allow_test_keys, decisions_doc=dec_doc)
            write_text_atomic(args.out, json.dumps(gate_rec, ensure_ascii=False, indent=2) + "\n")
            write_run(args.run_path, record)
            if args.action == "verify" and gate_rec["outcome"] != "VERIFIED":
                return 4
        except (StrictYAMLError, RecordInvalid, ValueError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except AuditConflict as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 7
        except AnchorRejected as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except (AuditUnavailable, Z3Unavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
