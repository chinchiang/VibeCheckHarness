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

    expire = run.add_parser("expire", help="close a SUSPENDED/STOPPED run via resume_expired after engagement validity ends (BL-69; #147)")
    expire.add_argument("--root", type=Path, required=True, help="bundle repository root")
    expire.add_argument("--run", dest="run_path", type=Path, required=True, help="path to the run record JSON")
    expire.add_argument("--audit-log", type=Path, required=True)
    expire.add_argument("--z3-key", type=Path, required=True)
    expire.add_argument("--anchor-state", type=Path, required=True)
    expire.add_argument("--at", help="ISO 8601 timestamp after engagement.validity.not_after (default: now)")
    expire.add_argument("--reason", default="engagement validity expired before run resumed")
    expire.add_argument("--allow-test-keys", action="store_true")
    expire.add_argument("--json", dest="as_json", action="store_true")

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

    lite_init = commands.add_parser("init", help="initialize Lite single_host profile (docs/08 section 11.20; #144)")
    lite_init.add_argument("--dir", dest="config_dir", type=Path, default=Path("vibecheck-lite"),
                           help="output directory for signed Lite configuration files (never overwritten)")
    lite_init.add_argument("--key-dir", type=Path, default=None,
                           help="directory outside --dir for the three passphrase-encrypted Ed25519 keys")
    lite_init.add_argument("--person", dest="person_id", default="operator", help="operator person_id")
    lite_init.add_argument("--display-name", default=None, help="operator display name")
    lite_init.add_argument("--repo-url", default="https://git.example.local/project", help="target repository URL")
    lite_init.add_argument("--repo-owner", default=None, help="repository owner (default: --person)")
    lite_init.add_argument("--engagement-id", default="eng-lite-single-host-001", help="engagement_id")
    lite_init.add_argument("--purpose", default="Lite 單機白箱安全驗證", help="engagement purpose")
    lite_init.add_argument("--mode", choices=["public", "self-hosted", "static"], default=None,
                           help="explicit data-class / model choice (omitted -> fail-closed C guidance)")
    lite_init.add_argument("--public-package-registry", default=None,
                           help="optional https:// public package registry origin (default: null / offline)")
    lite_init.add_argument("--source-jurisdiction", default="TW", help="source jurisdiction code (default: TW)")
    lite_init.add_argument("--registry-location", default="key-registry.yaml", help="key_registry.location value")
    lite_init.add_argument("--tools-location", default="tools.yaml", help="tool_registry_ref value")
    lite_init.add_argument("--at", default=None, help="ISO 8601 timestamp (default: now)")
    lite_init.add_argument("--confirm", action="store_true", help="confirm and sign the engagement draft (G0a)")
    lite_init.add_argument("--json", dest="as_json", action="store_true", help="machine-readable JSON output")

    doc_cmd = commands.add_parser("doctor", help="check environment, key protection, and Lite single_host config (#144)")
    doc_cmd.add_argument("--dir", dest="config_dir", type=Path, default=None, help="Lite configuration directory to verify")
    doc_cmd.add_argument("--key-dir", type=Path, default=None, help="key directory to verify (encryption & 0600 permissions)")
    doc_cmd.add_argument("--person", dest="person_id", default=None, help="operator person_id (inferred from engagement if omitted)")
    doc_cmd.add_argument("--allow-no-container", action="store_true",
                         help="warn instead of failing when no container runtime is available (static-only slice)")
    doc_cmd.add_argument("--at", default=None, help="ISO 8601 timestamp for offline validity checks (default: now)")
    doc_cmd.add_argument("--json", dest="as_json", action="store_true", help="machine-readable JSON output")

    rep_cmd = commands.add_parser("report", help="report operations (withdraw; BL-54; #147)").add_subparsers(dest="action", required=True)
    rep_wd = rep_cmd.add_parser("withdraw", help="produce a signed engagement-level report-withdrawal document (BL-54)")
    rep_wd.add_argument("--root", type=Path, required=True, help="bundle repository root")
    rep_wd.add_argument("--config-dir", default=CONFIG_DIR, help=f"configuration directory under --root (default: {CONFIG_DIR})")
    rep_wd.add_argument("--withdrawal-id", required=True, help="withdrawal ID (e.g. WD-001)")
    rep_wd.add_argument("--report", dest="report_path", type=Path, required=True, help="path to the withdrawn report-manifest JSON")
    rep_wd.add_argument("--reason", required=True,
                        choices=["confirmation_overturned", "approval_invalidated", "key_compromised", "factual_error", "other"])
    rep_wd.add_argument("--detail", required=True, help="human-readable withdrawal detail")
    rep_wd.add_argument("--test-lead", required=True, help="person_id:key_pem of the test_lead signer")
    rep_wd.add_argument("--security-reviewer", required=True, help="person_id:key_pem of the security_reviewer signer")
    rep_wd.add_argument("--superseded-by", type=Path, default=None, help="optional superseding report-manifest JSON")
    rep_wd.add_argument("--withdrawn-at", default=None, help="ISO 8601 signing timestamp (default: now)")
    rep_wd.add_argument("--customer-notified-at", default=None, help="optional ISO 8601 customer notification timestamp")
    rep_wd.add_argument("--out", type=Path, required=True, help="output path for the report-withdrawal JSON")
    rep_wd.add_argument("--allow-test-keys", action="store_true")
    rep_wd.add_argument("--json", dest="as_json", action="store_true")

    keys_cmd = commands.add_parser("keys", help="key registry operations (impact; BL-53; #147)").add_subparsers(dest="action", required=True)
    keys_imp = keys_cmd.add_parser("impact", help="list signed documents, runs, and reports affected by a key fingerprint (BL-53)")
    keys_imp.add_argument("--root", type=Path, required=True, help="bundle directory to scan")
    keys_imp.add_argument("--fingerprint", required=True, help="Ed25519 key fingerprint (ed25519:SHA256:...)")
    keys_imp.add_argument("--json", dest="as_json", action="store_true")

    aud_cmd = commands.add_parser("audit", help="audit log verification (T-05; #149)").add_subparsers(dest="action", required=True)
    aud_ver = aud_cmd.add_parser("verify", help="verify audit hash chain and Z3 anchor countersignatures (docs/08 §4.2)")
    aud_ver.add_argument("--log", dest="log_path", type=Path, required=True, help="path to the audit JSONL file")
    aud_ver.add_argument("--key-registry", type=Path, default=None, help="optional key-registry.yaml to verify signatures")
    aud_ver.add_argument("--toolkit", type=Path, default=None, help="optional toolkit.yaml to verify key-registry root pin")
    aud_ver.add_argument("--run", dest="run_path", type=Path, default=None, help="optional run record JSON to cross-check audit_anchors")
    aud_ver.add_argument("--json", dest="as_json", action="store_true")

    lic_cmd = commands.add_parser("licenses", help="supply-chain license registry checks (T-01; #149)").add_subparsers(dest="action", required=True)
    lic_chk = lic_cmd.add_parser("check", help="verify lockfile dependencies against licenses.yaml (N-29, M1-X7)")
    lic_chk.add_argument("--lock", dest="lock_path", type=Path, default=Path("requirements.txt"), help="lockfile or requirements.txt path")
    lic_chk.add_argument("--licenses", dest="licenses_path", type=Path, default=Path("docs/examples/licenses.yaml"), help="licenses.yaml path")
    lic_chk.add_argument("--require-hashes", action="store_true", help="require --hash=sha256:... on every locked dependency")
    lic_chk.add_argument("--json", dest="as_json", action="store_true")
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
    elif args.command == "run" and args.action == "expire":
        import json
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .keys import jsonstrict
        from .keys.registry import parse_dt
        from .keys.yamlstrict import StrictYAMLError
        from .models import RecordInvalid
        from .ops import OpsError, expire_resumable_run
        from .runs.manifest import write_run

        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")
        try:
            z3_key, _ = load_key(args.z3_key, parser)
            record = jsonstrict.loads(args.run_path.read_text(encoding="utf-8"))
            at = args.at or datetime.now(timezone.utc).isoformat(timespec="seconds")
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            expire_resumable_run(
                args.root, writer, record, at=at, countersigner=LocalCountersigner(args.anchor_state, z3_key),
                reason=args.reason, allow_test_keys=args.allow_test_keys,
            )
            write_run(args.run_path, record)
            if args.as_json:
                print(json.dumps({"run_id": record["run_id"], "status": record["status"], "gaps": record["gaps"]}, ensure_ascii=False))
        except OpsError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return exc.exit_code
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
    elif args.command == "init":
        import json

        from .lite import DATA_CLASS_GUIDANCE, LiteInitError, init_single_host

        if args.mode is None:
            print(DATA_CLASS_GUIDANCE, file=sys.stderr)
            return 5
        passphrase = os.getenv(PASSPHRASE_ENV) or (
            getpass.getpass("Passphrase to encrypt the three Ed25519 keys: ") if sys.stdin.isatty() else ""
        )
        if not passphrase or not passphrase.strip():
            print(f"vibecheck: a passphrase is required (type at terminal or set {PASSPHRASE_ENV})", file=sys.stderr)
            return 2
        confirmed = bool(args.confirm)
        if not confirmed and sys.stdin.isatty():
            answer = input(f"Confirm and sign Lite single_host engagement ({args.engagement_id}, mode={args.mode})? [y/N]: ").strip().lower()
            confirmed = answer in ("y", "yes")
        resolved_cfg = args.config_dir.resolve()
        key_dir = args.key_dir if args.key_dir is not None else resolved_cfg.parent / f".{resolved_cfg.name}-keys"
        try:
            res = init_single_host(
                args.config_dir,
                key_dir=key_dir,
                person_id=args.person_id,
                repo_url=args.repo_url,
                repo_owner=args.repo_owner or args.person_id,
                engagement_id=args.engagement_id,
                mode=args.mode,
                passphrase=passphrase.encode("utf-8"),
                confirm=confirmed,
                display_name=args.display_name,
                purpose=args.purpose,
                source_jurisdiction=args.source_jurisdiction,
                public_package_registry=args.public_package_registry,
                registry_location=args.registry_location,
                tools_location=args.tools_location,
                at=args.at,
            )
        except LiteInitError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return exc.exit_code
        if args.as_json:
            print(json.dumps({
                "config_dir": str(res.config_dir),
                "key_dir": str(res.key_dir),
                "person_id": res.person_id,
                "mode": res.mode,
                "data_class": res.data_class,
                "keys": {k: str(v) for k, v in res.key_paths.items()},
                "configs": {k: str(v) for k, v in res.config_paths.items()},
            }, ensure_ascii=False))
        else:
            print(res.summary)
            print(f"已寫入設定檔：{res.config_dir}")
            print(f"已寫入三把加密金鑰：{res.key_dir}")
        return 0
    elif args.command == "doctor":
        import json

        from .lite import doctor_check

        report = doctor_check(
            args.config_dir,
            key_dir=args.key_dir,
            person_id=args.person_id,
            require_container=not args.allow_no_container,
            at=args.at,
        )
        if args.as_json:
            print(json.dumps(report.to_dict(), ensure_ascii=False))
        else:
            for item in report.checks:
                print(f"[{item.status.upper():4s}] {item.name}: {item.detail}")
        return report.exit_code
    elif args.command == "report" and args.action == "withdraw":
        import json
        from datetime import datetime, timezone

        from .keys.yamlstrict import StrictYAMLError
        from .models import RecordInvalid
        from .ops import OpsError, SignerKey, withdraw_report, write_withdrawal

        def _parse_signer(spec: str, flag: str) -> SignerKey:
            parts = spec.split(":", 1)
            if len(parts) != 2 or not all(parts):
                parser.error(f"{flag} must be person_id:key_pem")
            loaded, _ = load_key(Path(parts[1]), parser)
            return SignerKey(parts[0], loaded)

        try:
            tl = _parse_signer(args.test_lead, "--test-lead")
            sr = _parse_signer(args.security_reviewer, "--security-reviewer")
            at = args.withdrawn_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
            wd = withdraw_report(
                args.root,
                withdrawal_id=args.withdrawal_id,
                report_manifest=args.report_path,
                reason=args.reason,
                detail=args.detail,
                test_lead=tl,
                security_reviewer=sr,
                withdrawn_at=at,
                customer_notified_at=args.customer_notified_at,
                superseded_by=args.superseded_by,
                config_dir=args.config_dir,
                allow_test_keys=args.allow_test_keys,
            )
            write_withdrawal(args.out, wd)
            if args.as_json:
                print(json.dumps(wd, ensure_ascii=False))
            else:
                print(f"wrote report-withdrawal {wd['withdrawal_id']} -> {args.out}")
        except OpsError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return exc.exit_code
        except (StrictYAMLError, RecordInvalid, ValueError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        return 0
    elif args.command == "keys" and args.action == "impact":
        import json

        from .ops import OpsError, keys_impact

        try:
            imp = keys_impact(args.root, fingerprint=args.fingerprint)
        except OpsError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return exc.exit_code
        if args.as_json:
            print(json.dumps(imp.to_dict(), ensure_ascii=False))
        else:
            print(f"fingerprint: {imp.fingerprint}")
            print(f"affected_runs ({len(imp.affected_runs)}): {', '.join(imp.affected_runs) or '(none)'}")
            print(f"affected_reports ({len(imp.affected_reports)}): {', '.join(imp.affected_reports) or '(none)'}")
            for hit in imp.items:
                print(f"  - {hit.path} [{hit.kind}] {hit.role_or_event} run={hit.run_id or '-'} id={hit.record_id or '-'}")
            print(imp.recovery_guidance)
        return 0
    elif args.command == "audit" and args.action == "verify":
        import json

        from .audit import verify_audit_log
        from .keys import jsonstrict, yamlstrict
        from .keys.yamlstrict import StrictYAMLError

        try:
            reg_doc = yamlstrict.load(args.key_registry.read_text(encoding="utf-8")) if args.key_registry is not None else None
            tk_doc = yamlstrict.load(args.toolkit.read_text(encoding="utf-8")) if args.toolkit is not None else None
            run_doc = jsonstrict.loads(args.run_path.read_text(encoding="utf-8")) if args.run_path is not None else None
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except (StrictYAMLError, ValueError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 4 if args.key_registry is not None else 3

        aud_res = verify_audit_log(args.log_path, registry=reg_doc, toolkit=tk_doc, run_record=run_doc)
        if args.as_json:
            print(json.dumps(aud_res.to_dict(), ensure_ascii=False))
        else:
            if aud_res.ok:
                print(f"OK: {aud_res.events_checked} events, {aud_res.anchors_checked} anchors verified")
            else:
                for p in aud_res.problems:
                    print(f"FAIL: {p}", file=sys.stderr)
        return aud_res.exit_code
    elif args.command == "licenses" and args.action == "check":
        import json

        from .licenses import check_licenses

        lic_res = check_licenses(args.lock_path, args.licenses_path, require_hashes=args.require_hashes)
        if args.as_json:
            print(json.dumps(lic_res.to_dict(), ensure_ascii=False))
        else:
            if lic_res.ok:
                print(f"OK: {lic_res.packages_checked} dependencies verified against {args.licenses_path}")
            else:
                for p in lic_res.problems:
                    print(f"FAIL: {p}", file=sys.stderr)
        return lic_res.exit_code
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
