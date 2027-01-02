# SPDX-License-Identifier: Apache-2.0
"""`python -m vibecheck`: the runtime command line."""

from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import __version__

PASSPHRASE_ENV = "VIBECHECK_KEY_PASSPHRASE"
CONFIG_DIR = "docs/examples"
PUBLISH_NOT_CONNECTED_EXIT = 9      # docs/08 exit codes: a service the command depends on is unavailable



def _step_at(given: str | None, writer: Any, *, countersigner: Any, decided_at: Any = None) -> str:
    """The time of a step a command holds: its --at, or the time of the anchor Z3 was sent for it and the log does not
    hold (the write failed, the process ended): held again at that time, the step is the same request, and Z3 answers
    with the anchor it signed (#266). A gate the log holds the decision of already, with a write after it that failed
    (G0b's end, the run record), is held again at the time it was decided: the same decision (#269). `decided_at` gives
    that time only for a decision an anchor follows in a log that verifies (gates.anchored_decision_time, #287).
    The time of the anchor in flight is the one `countersigner` (Z3) signed it at: a note of a request in flight that
    Z3 did not sign gives no time (#290). With none of these, the machine's clock. An --at that is not that time is
    refused by the writer (AnchorInFlight, AuditConflict)."""
    from datetime import datetime, timezone

    if given:
        return given
    in_flight = writer.in_flight_time(countersigner)
    if in_flight:
        return str(in_flight)
    decided = decided_at() if decided_at is not None else None
    if decided:
        return str(decided)
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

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


def add_run_end_anchor_arguments(command: argparse.ArgumentParser) -> None:
    """--z3-key, --anchor-state and --z3-subprocess of `run start`, `run resume` and `run abort`: with them a run that
    ends is closed with a `run_end` anchor (03 section 13). `run start`, and a `run resume` that lets the run go on,
    refuse to run without them (exit 3, #258): a run with no anchor never passes the validator."""
    command.add_argument("--z3-key", type=Path,
                         help="PEM of the Z3 executor key that countersigns the run_end anchor; `run start` needs it (exit 3 "
                              f"without it). The passphrase of an encrypted key is asked for at the terminal, or read from {PASSPHRASE_ENV}")
    command.add_argument("--anchor-state", type=Path,
                         help="the countersigner's state file: it numbers the engagement's anchors and is kept between runs "
                              "(with --z3-key)")
    command.add_argument("--z3-subprocess", action="store_true",
                         help="keep the Z3 private key in a child process (SubprocessCountersigner, single_host; with --z3-key)")


def run_end_countersigner(args: argparse.Namespace, parser: argparse.ArgumentParser) -> Any:
    """The countersigner --z3-key and --anchor-state ask for, or None when neither is given. One without the other is
    an error, and so is a published TEST ONLY key without --allow-test-keys: an anchor anyone can sign proves nothing."""
    if args.z3_key is None and args.anchor_state is None:
        if args.z3_subprocess:
            parser.error("--z3-subprocess needs --z3-key and --anchor-state")
        return None
    if args.z3_key is None or args.anchor_state is None:
        parser.error("--z3-key and --anchor-state go together")
    from .audit import LocalCountersigner, SubprocessCountersigner
    from .keys.registry import test_only_private_name

    if args.z3_subprocess:
        return SubprocessCountersigner(args.anchor_state, args.z3_key, allow_test_keys=args.allow_test_keys)
    z3_key, encrypted = load_key(args.z3_key, parser)
    test_name = test_only_private_name(z3_key)
    if test_name is not None and not args.allow_test_keys:
        parser.error(f"--z3-key is the published TEST ONLY key {test_name!r}: anyone can sign with it "
                     "(--allow-test-keys for tests and demos)")
    if not encrypted and test_name is None:
        print(f"warning: {args.z3_key} is not encrypted; docs/08 section 11.20 expects a passphrase-encrypted key file",
              file=sys.stderr)
    return LocalCountersigner(args.anchor_state, z3_key)


@contextlib.contextmanager
def _telling_contacts(root: Path, record: dict[str, Any]) -> Iterator[None]:
    """An error that leaves a target changed is told with the ROE's contacts, before what the error itself says."""
    from .runs.execute_job import TargetNotRestored, contacts_text
    from .runs.target_checks import STOPS, left_changed

    try:
        yield
    except TargetNotRestored:                       # told with its contacts already
        raise
    except STOPS as exc:
        left = left_changed(exc)
        if left is not None:
            print(f"vibecheck: {left}; tell the ROE's contacts now: {contacts_text(root, record)}", file=sys.stderr)
        raise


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
    init.add_argument("--z3-subprocess", action="store_true",
                      help="isolate Z3 private key in a child process via SubprocessCountersigner (single_host; #156)")
    init.add_argument("--anchor-state", type=Path,
                      help="the local countersigner's state file: it numbers the engagement's anchors and is kept between "
                           "runs (with --audit-log)")
    init.add_argument("--at", help="ISO 8601 time of run_created (with --audit-log; default: now)")
    init.add_argument("--kind", dest="run_kind", choices=["initial", "regression"], default="initial",
                      help="regression (#372): the run of a regression draft of a run that ended; needs --parent-run, "
                           "--parent-audit-log, --plans-dir, --draft and --audit-log")
    init.add_argument("--parent-run", type=Path, help="the run record of the parent run (with --kind regression)")
    init.add_argument("--parent-audit-log", type=Path, help="the audit log of the parent run (with --kind regression)")
    init.add_argument("--plans-dir", type=Path,
                      help="the directory the parent's `run report` wrote its CMD-5 plan to, its --out-dir (with --kind regression)")
    init.add_argument("--draft", help="the draft of the parent the run comes from, FD-001 (with --kind regression)")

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
    wb.add_argument("--z3-subprocess", action="store_true",
                    help="isolate Z3 private key in a child process via SubprocessCountersigner (single_host; #156)")

    claim = run.add_parser("claim", help="claim a run as an initiator (docs/02 section 1.5; #145)")
    claim.add_argument("--run", dest="run_path", type=Path, required=True, help="path to the run record JSON")
    claim.add_argument("--audit-log", type=Path, required=True)
    claim.add_argument("--z3-key", type=Path, required=True)
    claim.add_argument("--anchor-state", type=Path, required=True)
    claim.add_argument("--claimant", required=True, help="person_id:role:key_pem")
    claim.add_argument("--at", help="ISO 8601 timestamp (default: now)")
    claim.add_argument("--allow-test-keys", action="store_true")

    job_plan = run.add_parser("plan-job", help="plan a B4 job on a testcase the run's G4 approved; an S2 job then waits "
                              "for its G5 (docs/08 section 2.3; #295)")
    job_plan.add_argument("--root", type=Path, required=True)
    job_plan.add_argument("--run", dest="run_path", type=Path, required=True, help="path to the run record JSON")
    job_plan.add_argument("--job-id", required=True)
    job_plan.add_argument("--testcase", required=True, help="testcase file, a path relative to --root")
    job_plan.add_argument("--target", dest="target_id", required=True, help="one of the testcase's target_ids")
    job_plan.add_argument("--inventory", default=None, help="W0 inventory, a path relative to --root (the reads it "
                          "proves, D5)")

    execute = run.add_parser("execute-job", help="run a planned B4 job and record it, or finish one that stopped half way; "
                             "S0, and S1 that does not write, on local targets (docs/08 section 2.3; #303, #314)")
    execute.add_argument("--root", type=Path, required=True, help="bundle repository root")
    execute.add_argument("--run", dest="run_path", type=Path, required=True, help="path to the run record JSON")
    execute.add_argument("--audit-log", type=Path, required=True)
    execute.add_argument("--z3-key", type=Path, required=True, help="PEM of the Z3 executor key: signs the job ledger and the "
                         "job's progress, and countersigns the anchors")
    execute.add_argument("--anchor-state", type=Path, required=True)
    execute.add_argument("--job-ledger", type=Path, required=True, help="the Z3 job ledger (SQLite)")
    execute.add_argument("--job-id", required=True)
    execute.add_argument("--testcase", required=True, help="the job's testcase file, a path relative to --root")
    execute.add_argument("--out", type=Path, required=True, help="where the testresult is written; the same path finishes a "
                         "job that stopped half way (<out>.progress), without running it again")
    execute.add_argument("--allow-test-keys", action="store_true")

    seeds = run.add_parser("seed-threats", help="W5 of a run that tests afterwards: apply what G2 rejected and write the seed "
                           "threats, every white-box cluster that is not rejected (#363)")
    seeds.add_argument("--root", type=Path, required=True, help="bundle repository root")
    seeds.add_argument("--run", dest="run_path", type=Path, required=True, help="path to the run record JSON")
    seeds.add_argument("--audit-log", type=Path, required=True)
    seeds.add_argument("--z3-key", type=Path, required=True, help="PEM of the Z3 executor key: countersigns the anchors")
    seeds.add_argument("--anchor-state", type=Path, required=True)
    seeds.add_argument("--cluster", dest="clusters", action="append", default=[], help="a cluster of the run, a path relative to "
                       "--root; once for each")
    seeds.add_argument("--verdict", dest="verdicts", action="append", default=[], help="a verdict version of the run; once for each")
    seeds.add_argument("--threat", dest="threats", action="append", default=[], help="a threat that names a cluster of the run "
                       "(source_cluster_id); once for each")
    seeds.add_argument("--manual", dest="manual", action="append", default=None, metavar="REQUIREMENT_ID=REASON",
                       help="an approved invariant no W4 test covers, and why it is left to people; once for each")
    seeds.add_argument("--out-dir", type=Path, required=True, help="where seed-threats.<run>.example.json and the versions that "
                       "apply a G2 rejection are written")
    seeds.add_argument("--allow-test-keys", action="store_true")
    adjudicate = run.add_parser("adjudicate", help="B5: make the black-box cluster and the verdict of every threat whose jobs "
                                "are over, and the next verdict version of a white-box cluster a test ran on, from the results "
                                "run execute-job left (docs/05 section 4; #360, #363)")
    adjudicate.add_argument("--root", type=Path, required=True, help="bundle repository root")
    adjudicate.add_argument("--run", dest="run_path", type=Path, required=True, help="path to the run record JSON")
    adjudicate.add_argument("--audit-log", type=Path, required=True)
    adjudicate.add_argument("--z3-key", type=Path, required=True, help="PEM of the Z3 executor key: countersigns the anchors")
    adjudicate.add_argument("--anchor-state", type=Path, required=True)
    adjudicate.add_argument("--result", dest="results", action="append", default=[], help="a testresult a job of the run left, "
                            "a path relative to --root; once for every job that left one")
    adjudicate.add_argument("--testcase", dest="testcases", action="append", default=[], help="the testcase file of a job that "
                            "ran or may still run, a path relative to --root; once for each")
    adjudicate.add_argument("--threat", dest="threats", action="append", default=[], help="the threat file of those testcases, "
                            "a path relative to --root; once for each")
    adjudicate.add_argument("--inventory", default=None, help="the W0 inventory the run pinned, a path relative to --root (the "
                            "severity of a cluster is read from it)")
    adjudicate.add_argument("--cluster", dest="clusters", action="append", default=[], help="a white-box cluster a job left a "
                            "result on (a testcase with source_cluster_id), a path relative to --root; once for each (#363)")
    adjudicate.add_argument("--verdict", dest="verdicts", action="append", default=[], help="a verdict version of such a cluster; "
                            "once for every version of each")
    adjudicate.add_argument("--seed-threats", default=None, help="the seed threats run seed-threats wrote, a path relative to "
                            "--root (with --cluster)")
    adjudicate.add_argument("--parent-run", type=Path, default=None, help="a regression run: the run record of its parent; the "
                            "cluster of a threat the parent has a cluster of is carried from it (#372)")
    adjudicate.add_argument("--parent-audit-log", type=Path, default=None, help="a regression run: the audit log of its parent")
    adjudicate.add_argument("--plans-dir", type=Path, default=None, help="a regression run: the directory of the plan of its parent")
    adjudicate.add_argument("--parent-cluster", dest="parent_clusters", action="append", default=[], help="a regression run: a "
                            "cluster of its parent, a path relative to --root; once for every one")
    adjudicate.add_argument("--parent-verdict", dest="parent_verdicts", action="append", default=[], help="a regression run: the "
                            "latest verdict of a cluster of its parent; once for each")
    adjudicate.add_argument("--out-dir", type=Path, required=True, help="where cluster.<id>.example.json and "
                            "verdict.<id>.example.json are written")
    adjudicate.add_argument("--allow-test-keys", action="store_true")

    report = run.add_parser("report", help="B6: write the report of a black-box run (manifest, JSON with the traceability "
                            "matrix, SARIF) and end the run with its run_end anchor (docs/02 B6; #362)")
    report.add_argument("--root", type=Path, required=True, help="bundle repository root")
    report.add_argument("--run", dest="run_path", type=Path, required=True, help="path to the run record JSON")
    report.add_argument("--audit-log", type=Path, required=True)
    report.add_argument("--z3-key", type=Path, required=True, help="PEM of the Z3 executor key: countersigns the run_end anchor")
    report.add_argument("--anchor-state", type=Path, required=True)
    report.add_argument("--report-id", required=True, help="the id of the report, e.g. RPT-2026-12-30-001")
    for flag, dest, what in (("--result", "results", "a testresult a job of the run left; once for every job that left one"),
                             ("--testcase", "testcases", "a testcase of the run; once for each"),
                             ("--threat", "threats", "the threat of those testcases; once for each"),
                             ("--cluster", "clusters", "a cluster `run adjudicate` wrote; once for each"),
                             ("--verdict", "verdicts", "a verdict `run adjudicate` wrote; once for each")):
        report.add_argument(flag, dest=dest, action="append", default=[], help=f"{what} (a path relative to --root)")
    report.add_argument("--inventory", default=None, help="the W0 inventory the run pinned, a path relative to --root (endpoint "
                        "coverage is read from it)")
    report.add_argument("--out-dir", type=Path, required=True, help="where report-manifest.<run>.example.json is written")
    report.add_argument("--report-dir", type=Path, required=True, help="where blackbox.json, blackbox.sarif and limitations.md "
                        "are written")
    report.add_argument("--allow-test-keys", action="store_true")

    own_check = run.add_parser("ownership-check", help="check the ownership of the ROE's targets and record it "
                               "(ownership_check); needs VIBECHECK_Z3_SECRET_STORE and VIBECHECK_SCOPE_PROXY_PYTHON (docs/08 section 5.3)")
    drill = run.add_parser("restore-drill", help="run the restore drill of the ROE's database and record it "
                           "(restore_drill); needs VIBECHECK_Z3_SECRET_STORE, VIBECHECK_Z3_SQL_DIR and VIBECHECK_Z3_SNAPSHOT_DIR (docs/08 section 5.3)")
    session_check = run.add_parser("session-check", help="ask the whoami of the ROE's test roles with their sessions and record "
                                   "it (session_login): a job that is sent as a role runs when its whoami was the role's for the "
                                   "batch; needs VIBECHECK_Z3_SECRET_STORE and VIBECHECK_SCOPE_PROXY_PYTHON (docs/08 section 11.8)")
    for check, id_flag, id_help in ((own_check, "--batch-id", "name of this batch of checks"),
                                    (session_check, "--batch-id", "name of this batch of checks"),
                                    (drill, "--drill-id", "name of this drill")):
        check.add_argument("--root", type=Path, required=True, help="bundle repository root")
        check.add_argument("--run", dest="run_path", type=Path, required=True, help="path to the run record JSON")
        check.add_argument("--audit-log", type=Path, required=True)
        check.add_argument("--z3-key", type=Path, required=True, help="PEM of the Z3 executor key: signs the results and "
                           "countersigns the anchor")
        check.add_argument("--anchor-state", type=Path, required=True)
        check.add_argument(id_flag, dest="step_id", required=True, help=id_help)
        check.add_argument("--out", type=Path, required=True, help="where the signed results are written; the same path "
                           "finishes a step that stopped half way, without touching the target again")
        check.add_argument("--at", help="ISO 8601 timestamp (default: now)")
        check.add_argument("--allow-test-keys", action="store_true")
    drill.add_argument("--job-ledger", type=Path, required=True, help="the Z3 job ledger (SQLite): the drill holds the database "
                       "in it (#316)")
    release = run.add_parser("release-scope", help="release a database that a job or a restore drill of the run left held, when "
                             "its own command cannot put it back: signed by its infrastructure_owner (docs/03 section 5.8; #316)")
    release.add_argument("--root", type=Path, required=True, help="bundle repository root")
    release.add_argument("--run", dest="run_path", type=Path, required=True, help="the record of the run that holds it")
    release.add_argument("--job-ledger", type=Path, required=True, help="the Z3 job ledger (SQLite)")
    release.add_argument("--z3-key", type=Path, required=True, help="PEM of the Z3 executor key: signs the ledger row")
    release.add_argument("--resource", required=True, help="the database, as the refusal named it")
    release.add_argument("--reason", required=True, help="what the state of the database is, and how that is known")
    release.add_argument("--signer", required=True, help="person_id:key_pem of an infrastructure_owner of the key registry")
    release.add_argument("--allow-test-keys", action="store_true")
    session_check.add_argument("--role", dest="roles", action="append", default=[], help="a ROE test role, repeatable "
                               "(default: every role that has a whoami)")
    own_check.add_argument("--target", dest="target_ids", action="append", default=[], help="a ROE target id, repeatable "
                           "(default: every target)")

    unsuspend = run.add_parser("unsuspend", help="let a SUSPENDED run go on: the signed run_resume of its run_owner or an "
                               "initiator (docs/03 section 5.6); G0a, then G0b, are verified again after it")
    unsuspend.add_argument("--root", type=Path, required=True, help="bundle repository root")
    unsuspend.add_argument("--run", dest="run_path", type=Path, required=True, help="path to the run record JSON")
    unsuspend.add_argument("--audit-log", type=Path, required=True)
    unsuspend.add_argument("--z3-key", type=Path, required=True)
    unsuspend.add_argument("--anchor-state", type=Path, required=True)
    unsuspend.add_argument("--signer", required=True, help="person_id:key_pem of the run_owner or an initiator")
    unsuspend.add_argument("--at", help="ISO 8601 timestamp (default: now)")
    unsuspend.add_argument("--allow-test-keys", action="store_true")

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

    r_start = run.add_parser("start", help="start an M1 orchestrated run (T-09; #151)")
    r_start.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"), help="checkpoint and run ledger directory")
    r_start.add_argument("--run-id", required=True)
    r_start.add_argument("--root", type=Path, required=True,
                         help="directory the run's configuration paths are relative to (the repository root), as in `run init`")
    r_start.add_argument("--config-dir", default=CONFIG_DIR,
                         help=f"configuration directory, relative to --root and inside it (default: {CONFIG_DIR}); "
                              "--engagement, --toolkit and --key-registry are its files")
    r_start.add_argument("--trigger", choices=["manual", "schedule", "merge", "pull_request"], default="manual")
    r_start.add_argument("--pr-origin", choices=["same_repo", "fork"], default=None, help="required with --kind lane_a")
    r_start.add_argument("--engagement", dest="engagement_path", type=Path, required=True)
    r_start.add_argument("--key-registry", type=Path, required=True)
    r_start.add_argument("--toolkit", type=Path, required=True)
    r_start.add_argument("--repo", dest="repo_path", type=Path, required=True)
    r_start.add_argument("--commit", dest="repo_commit", required=True)
    r_start.add_argument("--kind", dest="run_kind", choices=["initial", "followup", "regression", "lane_a"], default="initial")
    r_start.add_argument("--plan", choices=["white_box", "black_box"], default="white_box",
                         help="every run's gates are held and anchored (needs --z3-key and --anchor-state; #258). white_box: "
                              "G0a, then the run waits at G1 for `run resume --invariants --approver`; black_box: G0b "
                              "follows G1. A --kind lane_a run has no G1 and nobody claims it")
    r_start.add_argument("--sign", action="store_true", help="sign initiator_claim with --signer and --key (required except lane_a)")
    r_start.add_argument("--signer", dest="signer_id", default=None)
    r_start.add_argument("--key", dest="signer_key_path", type=Path, default=None)
    r_start.add_argument("--at", default=None)
    r_start.add_argument("--allow-test-keys", action="store_true")
    r_start.add_argument("--json", dest="as_json", action="store_true")
    add_run_end_anchor_arguments(r_start)

    r_status = run.add_parser("status", help="show status of an M1 orchestrated run (T-09; #151)")
    r_status.add_argument("run_id")
    r_status.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"))
    r_status.add_argument("--exit-code", dest="use_status_exit_code", action="store_true")
    r_status.add_argument("--json", dest="as_json", action="store_true")

    r_abort = run.add_parser("abort", help="abort an M1 orchestrated run via external kill switch (T-09; #151)")
    r_abort.add_argument("run_id")
    r_abort.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"))
    r_abort.add_argument("--reason", required=True)
    r_abort.add_argument("--sign", action="store_true")
    r_abort.add_argument("--signer", dest="signer_id", required=True)
    r_abort.add_argument("--key", dest="signer_key_path", type=Path, required=True)
    r_abort.add_argument("--key-registry", type=Path, required=True)
    r_abort.add_argument("--toolkit", type=Path, default=None,
                         help="toolkit.yaml that pins the key registry; with --z3-key the run's audit log is verified "
                              "against them before its run_end is sent to Z3 (exit 3 without it; #277)")
    r_abort.add_argument("--allow-test-keys", action="store_true")
    r_abort.add_argument("--json", dest="as_json", action="store_true")
    add_run_end_anchor_arguments(r_abort)

    r_resume = run.add_parser("resume", help="resume an M1 orchestrated run from its last checkpoint (T-09; #151)")
    r_resume.add_argument("run_id")
    r_resume.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"))
    r_resume.add_argument("--engagement", dest="engagement_path", type=Path, required=True)
    r_resume.add_argument("--key-registry", type=Path, required=True)
    r_resume.add_argument("--toolkit", type=Path, required=True)
    r_resume.add_argument("--sign", action="store_true")
    r_resume.add_argument("--signer", dest="signer_id", default=None)
    r_resume.add_argument("--key", dest="signer_key_path", type=Path, default=None)
    r_resume.add_argument("--root", type=Path, default=None,
                          help="directory the run's configuration paths are relative to; every run needs it (exit 3 without "
                               "it): its gates are held by gates.writer")
    r_resume.add_argument("--invariants", default=None,
                          help="G1 of a white_box or black_box run: the invariants to approve, a path relative to --root")
    r_resume.add_argument("--approver", action="append", default=[],
                          help="G1 of a white_box or black_box run: person_id:role:key_pem of an approver (repeatable)")
    r_resume.add_argument("--at", default=None)
    r_resume.add_argument("--allow-test-keys", action="store_true")
    r_resume.add_argument("--json", dest="as_json", action="store_true")
    add_run_end_anchor_arguments(r_resume)

    r_est = run.add_parser("estimate", help="estimate calls, tokens, and USD cost before running (docs/08 §11.12; #159)")
    r_est.add_argument("--engagement", dest="engagement_path", type=Path, required=True)
    r_est.add_argument("--models", dest="models_path", type=Path, default=None, help="path to models.yaml (default: sibling of --engagement)")
    r_est.add_argument("--repo", dest="repo_path", type=Path, required=True)
    r_est.add_argument("--commit", dest="repo_commit", required=True)
    r_est.add_argument("--slices", dest="slice_count_override", type=int, default=None)
    r_est.add_argument("--json", dest="as_json", action="store_true")

    gate = commands.add_parser("gate", help="gate operations (list, verify G0a, approve G1; #145)").add_subparsers(dest="action", required=True)
    g_list = gate.add_parser("list", help="list recorded and pending gates of a run")
    g_list.add_argument("--run", dest="run_path", type=Path, required=True)
    g_list.add_argument("--json", dest="as_json", action="store_true")

    g_ver = gate.add_parser("verify", help="verify G0a on a run's engagement, or G0b on its ROE")
    g_ver.add_argument("--gate", dest="gate_name", choices=["G0a", "G0b"], default="G0a",
                       help="gate to verify (default: G0a); G0b reads roe.yaml, seed-manifest.yaml and licenses.yaml "
                            "from the run's configuration directory")
    g_ver.add_argument("--root", type=Path, required=True)
    g_ver.add_argument("--run", dest="run_path", type=Path, required=True)
    g_ver.add_argument("--audit-log", type=Path, required=True)
    g_ver.add_argument("--z3-key", type=Path, required=True)
    g_ver.add_argument("--anchor-state", type=Path, required=True)
    g_ver.add_argument("--gate-record-id", required=True)
    g_ver.add_argument("--out", type=Path, required=True, help="output path for the gate-record JSON")
    g_ver.add_argument("--at", help="ISO 8601 timestamp (default: now)")
    g_ver.add_argument("--allow-test-keys", action="store_true")
    g_ver.add_argument("--plans-dir", type=Path,
                       help="G0a of a regression run (#372): the directory of the CMD-5 plan of its parent, which the run's "
                            "log pins once G0a is VERIFIED")

    g_open = gate.add_parser("open", help="open G1..G5: the gate_opened event its timeout is measured from")
    g_open.add_argument("--gate", dest="gate_name", choices=["G1", "G2", "G3", "G4", "G5"], required=True)
    g_open.add_argument("--run", dest="run_path", type=Path, required=True)
    g_open.add_argument("--audit-log", type=Path, required=True)
    g_open.add_argument("--gate-record-id", required=True, help="the id `gate approve` decides the gate under")
    g_open.add_argument("--at", help="ISO 8601 timestamp (default: now)")
    g_open.add_argument("--job-id", default=None, help="S2 job_id (required for G5)")

    g_app = gate.add_parser("approve", help="decide G1..G5 gate record (G1 on invariants, G2 / G3 / G4 on each --item, "
                            "G5 on its --job-id)")
    g_app.add_argument("--gate", dest="gate_name", choices=["G1", "G2", "G3", "G4", "G5"], default="G1",
                       help="gate to decide (default: G1)")
    g_app.add_argument("--root", type=Path, required=True)
    g_app.add_argument("--run", dest="run_path", type=Path, required=True)
    g_app.add_argument("--audit-log", type=Path, required=True)
    g_app.add_argument("--z3-key", type=Path, required=True)
    g_app.add_argument("--anchor-state", type=Path, required=True)
    g_app.add_argument("--invariants", default=None, help="invariants.yaml path relative to --root (required for G1)")
    g_app.add_argument("--item", dest="items", action="append", default=[],
                       help="cluster (G2), threat (G3) or testcase (G4) file relative to --root, decided one by one "
                       "(repeatable; #295, #363)")
    g_app.add_argument("--job-id", default=None, help="S2 job_id (required for G5)")
    g_app.add_argument("--g4-gate-record-id", default=None, help="G4 GateRecord ID (required for G5)")
    g_app.add_argument("--gate-record-id", required=True)
    g_app.add_argument("--approver", action="append", required=True, help="person_id:role:key_pem (repeatable)")
    g_app.add_argument("--decisions", type=Path, default=None, help="optional decisions.yaml/json file (BL-84; G1, G3, G4)")
    g_app.add_argument("--carry-from", type=Path, default=None,
                       help="G1 or G3 of a regression run: the gate record of that gate of its parent, whose approvals "
                            "are carried (#372)")
    g_app.add_argument("--parent-run", type=Path, default=None,
                       help="G3 with --carry-from: the run record of the parent run (its ROE and its G3 records)")
    g_app.add_argument("--out", type=Path, required=True, help="output path for the gate-record JSON")
    g_app.add_argument("--at", help="ISO 8601 timestamp (default: now)")
    g_app.add_argument("--allow-test-keys", action="store_true")

    g_show = gate.add_parser("show", help="show sorted presentation package for a gate (docs/08 §4.2; #160)")
    g_show.add_argument("gate_id")
    g_show.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"))
    g_show.add_argument("--out", dest="out_dir", type=Path, default=None)
    g_show.add_argument("--json", dest="as_json", action="store_true")

    g_rej = gate.add_parser("reject", help="whole-gate reject with required --reason (forbidden for G2 -> exit 5; #160)")
    g_rej.add_argument("gate_id")
    g_rej.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"))
    g_rej.add_argument("--reason", required=True)
    g_rej.add_argument("--sign", action="store_true")
    g_rej.add_argument("--signer", dest="signer_id", required=True)
    g_rej.add_argument("--key", dest="signer_key_path", type=Path, required=True)
    g_rej.add_argument("--key-registry", type=Path, required=True)
    g_rej.add_argument("--at", default=None)
    g_rej.add_argument("--allow-test-keys", action="store_true")
    g_rej.add_argument("--json", dest="as_json", action="store_true")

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

    rep_show = rep_cmd.add_parser("show", help="show white-box report summary for a run (docs/08 §4.2; #162)")
    rep_show.add_argument("run_id")
    rep_show.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"))
    rep_show.add_argument("--json", dest="as_json", action="store_true")

    rep_exp = rep_cmd.add_parser("export", help="export white-box report in json, sarif, or markdown (docs/08 §4.2; #162)")
    rep_exp.add_argument("run_id")
    rep_exp.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"))
    rep_exp.add_argument("--format", dest="fmt", required=True, choices=["json", "sarif", "markdown", "html"])
    rep_exp.add_argument("--out", dest="out_dir", type=Path, required=True)
    rep_exp.add_argument("--include-rejected", action="store_true")
    rep_exp.add_argument("--include-pass", action="store_true")
    rep_exp.add_argument("--json", dest="as_json", action="store_true")

    rep_pub = rep_cmd.add_parser("publish", help="publish deduplicated findings and fix briefs (docs/08 §4.2, §11.16; #178)")
    rep_pub.add_argument("run_id")
    rep_pub.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"))
    rep_pub.add_argument("--engagement", dest="engagement_path", type=Path, required=True)
    rep_pub.add_argument("--key-registry", type=Path, required=True, help="key-registry.yaml the engagement is verified against")
    rep_pub.add_argument("--toolkit", type=Path, required=True, help="toolkit.yaml (trusted root keys)")
    rep_pub.add_argument("--allow-test-keys", action="store_true")
    rep_pub.add_argument("--at", default=None, help="verification time (RFC 3339); default now")
    rep_pub.add_argument("--existing-issues", dest="existing_issues_path", type=Path, default=None)
    rep_pub.add_argument("--dry-run", action="store_true")
    rep_pub.add_argument("--json", dest="as_json", action="store_true")

    fb_cmd = commands.add_parser("feedback", help="signed developer/reviewer feedback operations (docs/08 §4.2, §11.16; #178)").add_subparsers(dest="action", required=True)
    fb_add = fb_cmd.add_parser("add", help="create a signed feedback.schema.json record")
    fb_add.add_argument("--fingerprint", required=True)
    fb_add.add_argument("--label", required=True, choices=["false_positive", "true_positive", "wont_fix", "duplicate", "needs_info"])
    fb_add.add_argument("--reason", required=True)
    fb_add.add_argument("--sign", dest="sign_key", type=Path, required=True, help="path to Ed25519 private key PEM")
    fb_add.add_argument("--signer", dest="signer_id", required=True, help="person_id of signer")
    fb_add.add_argument("--role", dest="signer_role", required=True, help="role of signer (security_reviewer or app_owner)")
    fb_add.add_argument("--engagement-id", required=True)
    fb_add.add_argument("--run-id", required=True)
    fb_add.add_argument("--cluster-id", required=True)
    fb_add.add_argument("--feedback-id", default="FB-001")
    fb_add.add_argument("--duplicate-of", default=None)
    fb_add.add_argument("--assurance-profile", default="team")
    fb_add.add_argument("--signed-at", default=None)
    fb_add.add_argument("--out", dest="out_path", type=Path, default=None)
    fb_add.add_argument("--json", dest="as_json", action="store_true")

    keys_cmd = commands.add_parser("keys", help="key registry operations (impact, verify, show, fingerprint)").add_subparsers(dest="action", required=True)
    keys_imp = keys_cmd.add_parser("impact", help="list signed documents, runs, and reports affected by a key fingerprint (BL-53)")
    keys_imp.add_argument("--root", type=Path, required=True, help="bundle directory to scan")
    keys_imp.add_argument("--fingerprint", required=True, help="Ed25519 key fingerprint (ed25519:SHA256:...)")
    keys_imp.add_argument("--json", dest="as_json", action="store_true")

    keys_ver = keys_cmd.add_parser("verify", help="verify key-registry.yaml root pin, signature, and rollback version (T-07)")
    keys_ver.add_argument("registry_path", type=Path, help="path to key-registry.yaml")
    keys_ver.add_argument("--toolkit", type=Path, required=True, help="path to toolkit.yaml")
    keys_ver.add_argument("--allow-test-keys", action="store_true")
    keys_ver.add_argument("--json", dest="as_json", action="store_true")

    keys_shw = keys_cmd.add_parser("show", help="show entries from key-registry.yaml (T-07)")
    keys_shw.add_argument("registry_path", type=Path, help="path to key-registry.yaml")
    keys_shw.add_argument("--person", dest="person_id", default=None)
    keys_shw.add_argument("--fingerprint", default=None)
    keys_shw.add_argument("--json", dest="as_json", action="store_true")

    keys_fp = keys_cmd.add_parser("fingerprint", help="compute ed25519:SHA256:... fingerprint of a public key (T-07)")
    keys_fp.add_argument("pubkey_path", type=Path, help="path to public key file")
    keys_fp.add_argument("--json", dest="as_json", action="store_true")

    cfg_cmd = commands.add_parser("config", help="configuration validation (T-07; #150)").add_subparsers(dest="action", required=True)
    cfg_val = cfg_cmd.add_parser("validate", help="validate the 7 configuration files and cross-file rules")
    cfg_val.add_argument("--dir", dest="config_dir", type=Path, default=Path(CONFIG_DIR))
    cfg_val.add_argument("--allow-test-keys", action="store_true")
    cfg_val.add_argument("--json", dest="as_json", action="store_true")

    sign_cmd = commands.add_parser("sign", help="produce a detached Ed25519 JCS signature for a YAML/JSON document (T-08; #150)")
    sign_cmd.add_argument("doc_path", type=Path, help="YAML or JSON document to sign")
    sign_cmd.add_argument("--signer", required=True, help="person_id of the signer")
    sign_cmd.add_argument("--key", dest="key_path", type=Path, required=True, help="Ed25519 private key PEM")
    sign_cmd.add_argument("--out", type=Path, default=None, help="optional output path for the signature JSON")
    sign_cmd.add_argument("--allow-test-keys", action="store_true")
    sign_cmd.add_argument("--json", dest="as_json", action="store_true")

    eng_cmd = commands.add_parser("engagement", help="engagement verification (T-08; #150)").add_subparsers(dest="action", required=True)
    eng_ver = eng_cmd.add_parser("verify", help="offline G0a verification of engagement.yaml")
    eng_ver.add_argument("engagement_path", type=Path)
    eng_ver.add_argument("--key-registry", type=Path, required=True)
    eng_ver.add_argument("--toolkit", type=Path, required=True)
    eng_ver.add_argument("--at", default=None)
    eng_ver.add_argument("--allow-test-keys", action="store_true")
    eng_ver.add_argument("--json", dest="as_json", action="store_true")

    roe_cmd = commands.add_parser("roe", help="ROE verification (T-08; #150)").add_subparsers(dest="action", required=True)
    roe_ver = roe_cmd.add_parser("verify", help="offline G0b verification of roe.yaml")
    roe_ver.add_argument("roe_path", type=Path)
    roe_ver.add_argument("--engagement", dest="engagement_path", type=Path, required=True)
    roe_ver.add_argument("--key-registry", type=Path, required=True)
    roe_ver.add_argument("--toolkit", type=Path, required=True)
    roe_ver.add_argument("--tools", dest="tools_path", type=Path, default=None)
    roe_ver.add_argument("--licenses", dest="licenses_path", type=Path, default=None)
    roe_ver.add_argument("--seed-manifest", dest="seed_manifest_path", type=Path, default=None)
    roe_ver.add_argument("--models", dest="models_path", type=Path, default=None)
    roe_ver.add_argument("--at", default=None)
    roe_ver.add_argument("--allow-test-keys", action="store_true")
    roe_ver.add_argument("--json", dest="as_json", action="store_true")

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

    cal_cmd = commands.add_parser("calibrate", help="Calibration Lab and model lifecycle checks (M2; #163)").add_subparsers(dest="action", required=True)
    cal_run = cal_cmd.add_parser("run", help="run Calibration Lab on a corpus config (writes holdout_access_log on holdout)")
    cal_run.add_argument("--config", dest="config_path", type=Path, required=True)
    cal_run.add_argument("--split", choices=["calibration", "holdout"], default="calibration")
    cal_run.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"))
    cal_run.add_argument("--at", default=None)
    cal_run.add_argument("--json", dest="as_json", action="store_true")

    cal_rr = cal_cmd.add_parser("rerun-minimal", help="run 05 §5.8 minimal rerun set for a changed model_key")
    cal_rr.add_argument("--model-key", required=True)
    cal_rr.add_argument("--calibration", dest="calibration_path", type=Path, required=True)
    cal_rr.add_argument("--json", dest="as_json", action="store_true")

    cal_chk = cal_cmd.add_parser("check", help="check model retirement and valid_for_model_keys coverage (M2-X9/M2-X10)")
    cal_chk.add_argument("--models", dest="models_path", type=Path, default=Path("docs/examples/models.yaml"))
    cal_chk.add_argument("--calibration", dest="calibration_path", type=Path, default=None)
    cal_chk.add_argument("--at", default=None)
    cal_chk.add_argument("--json", dest="as_json", action="store_true")

    cal_rep = cal_cmd.add_parser("report", help="show a persisted Calibration Lab report (M-1..M-11)")
    cal_rep.add_argument("calibration_id")
    cal_rep.add_argument("--state-dir", type=Path, default=Path(".vibecheck-state"))
    cal_rep.add_argument("--format", dest="fmt", choices=["json", "md"], default="json")

    st_cmd = commands.add_parser("selftest", help="toolkit selftest suite (T-12, M1-X3, M2-X3; #153, #164)").add_subparsers(dest="action", required=True)
    st_run = st_cmd.add_parser("run", help="run ST-1..ST-7 selftest items and write selftest-report.json")
    st_run.add_argument("--items", default="ST-1,ST-3,ST-7", help="comma-separated selftest item IDs (default: ST-1,ST-3,ST-7)")
    st_run.add_argument("--out", type=Path, required=True, help="output path for selftest-report.json")
    st_run.add_argument("--milestone", default="M1", choices=["M1", "M2", "M3", "M4", "M5"])
    st_run.add_argument("--trigger", default="milestone",
                        choices=["milestone", "nightly", "model_change", "prompt_change", "commander_rule_change", "release"])
    st_run.add_argument("--at", default=None, help="ISO 8601 timestamp (default: now)")
    st_run.add_argument("--json", dest="as_json", action="store_true")

    db_cmd = commands.add_parser("db", help="Z1 database management (docs/08 §4.2, §7.2; #164)").add_subparsers(dest="action", required=True)
    db_mig = db_cmd.add_parser("migrate", help="apply SQL migrations from store/migrations/ idempotently")
    db_mig.add_argument("--db", dest="db_path", type=Path, default=Path(".vibecheck-state/vibecheck.db"),
                        help="SQLite database path (default: .vibecheck-state/vibecheck.db)")
    db_mig.add_argument("--migrations-dir", type=Path, default=None, help="override SQL migrations directory")
    db_mig.add_argument("--at", default=None, help="ISO 8601 timestamp (default: now)")
    db_mig.add_argument("--json", dest="as_json", action="store_true")

    mvp0a_cmd = commands.add_parser("mvp0a", help="offline MVP-0a static scan and local report viewer (docs/08 §4.2)").add_subparsers(dest="action", required=True)
    mvp0a_scan = mvp0a_cmd.add_parser("scan", help="run offline MVP-0a static check")
    mvp0a_web = mvp0a_cmd.add_parser("web", help="start local MVP-0a report web server")
    for mvp_sub in (mvp0a_scan, mvp0a_web):
        mvp_sub.add_argument("--dir", dest="work_dir", type=Path, required=True, help="engagement/workspace directory")
        mvp_sub.add_argument("--repo", dest="repo_dir", type=Path, required=True, help="target repository directory")
        mvp_sub.add_argument("--out", dest="out_dir", type=Path, required=True, help="output directory for MVP-0a artifacts")
        mvp_sub.add_argument("--commit", required=True, help="target repository commit hash (7..64 hex chars)")
        mvp_sub.add_argument("--package-snapshot", type=Path, default=None)
        mvp_sub.add_argument("--advisory-snapshot", type=Path, default=None)
        mvp_sub.add_argument("--build-provenance", default=None)
    mvp0a_scan.add_argument("--json", dest="as_json", action="store_true", help="emit machine-readable status JSON")
    mvp0a_web.add_argument("--no-open", action="store_true", help="print local URL without opening browser")
    args = parser.parse_args(argv)
    with contextlib.ExitStack() as held:            # the run record a command writes is held until the command ends
        return _dispatch(args, parser, held)


def _dispatch(args: argparse.Namespace, parser: argparse.ArgumentParser, held: contextlib.ExitStack[bool | None]) -> int:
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
        from .errors import IntegrityError
        from .runs.manifest import init_run, write_run
        of_a_regression = (args.parent_run, args.parent_audit_log, args.plans_dir, args.draft)
        if args.run_kind == "regression" and (any(v is None for v in of_a_regression) or args.audit_log is None):
            parser.error("--kind regression needs --parent-run, --parent-audit-log, --plans-dir, --draft and --audit-log")
        if args.run_kind != "regression" and any(v is not None for v in of_a_regression):
            parser.error("--parent-run, --parent-audit-log, --plans-dir and --draft require --kind regression")
        if args.audit_log is None and any(v for v in (args.z3_key, args.anchor_state, args.allow_test_keys, args.at)):
            parser.error("--z3-key, --anchor-state, --allow-test-keys and --at require --audit-log")
        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")
        try:
            if args.run_kind == "regression":
                from .runs.regression import regression_run
                from .keys import jsonstrict
                from .models import validate_record
                parent_record = dict(jsonstrict.loads(args.parent_run.read_text(encoding="utf-8")))
                validate_record("run", parent_record)
                record, parent_ended = regression_run(
                    args.root, run_id=args.run_id, repo_commit=args.repo_commit, trigger=args.trigger, plan=args.plan,
                    config_dir=args.config_dir, parent=parent_record, parent_log=args.parent_audit_log,
                    plans_dir=args.plans_dir, draft_id=args.draft, allow_test_keys=args.allow_test_keys)
            else:
                record = init_run(args.root, run_id=args.run_id, repo_commit=args.repo_commit, trigger=args.trigger,
                                  plan=args.plan, config_dir=args.config_dir)
            if args.audit_log is not None:
                if args.z3_key is None or args.anchor_state is None:
                    parser.error("--audit-log needs --z3-key and --anchor-state")
                from datetime import datetime, timezone

                from .audit import AnchorCountersigner, AuditWriter, LocalCountersigner, SubprocessCountersigner
                from .keys.registry import test_only_private_name
                from .runs.manifest import start_audit_log

                writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                     data_class=record["data_class"])
                init_cs: AnchorCountersigner
                if args.z3_subprocess:
                    init_cs = SubprocessCountersigner(args.anchor_state, args.z3_key, allow_test_keys=args.allow_test_keys)
                else:
                    z3_key, encrypted = load_key(args.z3_key, parser)
                    test_name = None if args.allow_test_keys else test_only_private_name(z3_key)
                    if test_name is not None:
                        parser.error(f"--z3-key is the published TEST ONLY key {test_name!r}: anyone can sign with it "
                                     "(--allow-test-keys for tests and demos)")
                    if not encrypted and test_only_private_name(z3_key) is None:
                        print(f"warning: {args.z3_key} is not encrypted; docs/08 section 11.20 expects a passphrase-encrypted key file",
                              file=sys.stderr)
                    init_cs = LocalCountersigner(args.anchor_state, z3_key)
                at = _step_at(args.at, writer, countersigner=init_cs)   # #266: a step Z3 signed is held again at its time
                if args.run_kind == "regression":
                    from .runs.regression import started_after
                    started_after(at, parent_ended, record["parent_run_id"])
                start_audit_log(writer, record, at=at, countersigner=init_cs,
                                allow_test_keys=args.allow_test_keys)
            write_run(args.out, record)
        except (StrictYAMLError, RecordInvalid, ValueError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except IntegrityError as exc:       # the parent's log does not verify: no run comes from it
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except AuditConflict as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 7
        except AnchorRejected as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
        except (AuditUnavailable, Z3Unavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
    elif args.command == "run" and args.action == "whitebox":
        from datetime import datetime, timezone

        from .audit import AnchorCountersigner, AnchorRejected, AuditConflict, AuditUnavailable, LocalCountersigner, SubprocessCountersigner, Z3Unavailable
        from .errors import IntegrityError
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
            wb_cs: AnchorCountersigner
            if args.z3_subprocess:
                wb_cs = SubprocessCountersigner(args.anchor_state, args.z3_key, allow_test_keys=args.allow_test_keys)
            else:
                z3_key, _ = load_key(args.z3_key, parser)
                if not args.allow_test_keys and test_only_private_name(z3_key) is not None:
                    parser.error("--z3-key is a published TEST ONLY key (--allow-test-keys for tests and demos)")
                wb_cs = LocalCountersigner(args.anchor_state, z3_key)
            claim_id, claim_role, claim_key = _parse_actor_key(args.claimant, "--claimant")
            approvers = [Approver(*_parse_actor_key(spec, "--approver")) for spec in args.approver]
            hmac_key = args.hmac_key_file.read_bytes()
            at = args.at or datetime.now(timezone.utc).isoformat(timespec="seconds")
            at_dt = datetime.fromisoformat(at.replace("Z", "+00:00"))
            use_builtin_w0_w1 = False
            w0_mod: Any = None
            w1_mod: Any = None
            sarif_mod: Any = None
            try:
                import importlib

                w0_mod = importlib.import_module("vchlib.w0_inventory")
                w1_mod = importlib.import_module("vchlib.w1_toolresults")
                sarif_mod = importlib.import_module("vchlib.sarif")
            except ImportError:
                use_builtin_w0_w1 = True

            if use_builtin_w0_w1:
                from .runs.w0_w1_builtin import scan_inventory_builtin, scan_w1_builtin

                def _scan_w0(rec: dict[str, Any]) -> Any:
                    return scan_inventory_builtin(
                        args.target, run_id=rec["run_id"], repo_commit=rec["repo_commit"],
                        generated_at=at_dt, hmac_key=hmac_key, hmac_key_ref=args.hmac_key_ref,
                        build_provenance=args.build_provenance,
                    )

                def _scan_w1(inv_result: Any) -> tuple[Any, Any]:
                    return scan_w1_builtin(inv_result)
            else:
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
                approvers=approvers, countersigner=wb_cs,
                scan_w0=_scan_w0, scan_w1=_scan_w1, config_dir=args.config_dir,
                report_id=args.report_id, allow_test_keys=args.allow_test_keys,
            )
        except IntegrityError as exc:       # the log does not verify: W5 does not send its run_end (#281)
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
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
            return 9
        except (AuditUnavailable, Z3Unavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
    elif args.command == "run" and args.action == "plan-job":
        import json

        from .audit import AuditConflict, AuditUnavailable
        from .models import RecordInvalid
        from .runs.artifacts import ArtifactBlocked
        from .runs.jobs import plan_job
        from .runs.manifest import run_to_write, write_run

        try:
            record = held.enter_context(run_to_write(args.run_path))
            job = plan_job(args.root, record, job_id=args.job_id, testcase=args.testcase, target_id=args.target_id,
                           inventory=args.inventory)
            write_run(args.run_path, record)
        except (RecordInvalid, ValueError, ArtifactBlocked) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except AuditConflict as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 7
        except AuditUnavailable as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
        print(json.dumps(job, ensure_ascii=False))
    elif args.command == "run" and args.action == "execute-job":
        import json
        import sqlite3
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .errors import IntegrityError
        from .executor import JobAlreadyExecuted, SignedJobLedger, SignedRestoreScopes, StaleLease
        from .models import RecordInvalid
        from .runs import execute_job as jobs_run
        from .runs.artifacts import ArtifactBlocked
        from .runs.manifest import run_to_write, write_run
        from .runs.target_checks import telling_what_is_left

        try:
            executor = jobs_run.configured_executor()
        except ValueError as exc:
            print(f"vibecheck: {exc}; nothing was written", file=sys.stderr)
            return 3
        if executor is None:
            print("vibecheck: run execute-job needs the Scope Proxy: VIBECHECK_SCOPE_PROXY_PYTHON names the Python that has "
                  "requirements-mitmproxy.txt; nothing was written", file=sys.stderr)
            return 3
        try:
            z3_key, _ = load_key(args.z3_key, parser)
            record = held.enter_context(run_to_write(args.run_path))
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            z3 = LocalCountersigner(args.anchor_state, z3_key)

            def left() -> str | None:
                return jobs_run.left_by(writer, record, args.job_id, args.out, z3_key, z3)

            with _telling_contacts(args.root, record):
                with telling_what_is_left(left):
                    state = jobs_run.configured_target_state()
                    scopes = SignedRestoreScopes(args.job_ledger, lease_seconds=jobs_run.LEASE_SECONDS, z3_key=z3_key)
                    ledger = SignedJobLedger(args.job_ledger, lease_seconds=jobs_run.LEASE_SECONDS, z3_key=z3_key)
                job = jobs_run.execute_job(
                    args.root, writer, record, executor=executor, state=state, job_id=args.job_id, testcase=args.testcase,
                    out=args.out, clock=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"), z3_key=z3_key,
                    countersigner=z3, ledger=ledger, scopes=scopes,
                    persist=lambda: write_run(args.run_path, record), allow_test_keys=args.allow_test_keys)
                with telling_what_is_left(left):
                    still_held = [row.resource for row in scopes.held_by(record["run_id"], f"job:{args.job_id}")]
        except (RecordInvalid, ValueError, ArtifactBlocked) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except (AuditConflict, StaleLease, JobAlreadyExecuted) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 7
        except IntegrityError as exc:       # the log does not verify: nothing is taken from it (PR #308)
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except jobs_run.TargetNotRestored as exc:
            print(f"vibecheck: {exc}; tell the ROE's contacts now: {jobs_run.contacts_text(args.root, record)}", file=sys.stderr)
            return 9
        except (AnchorRejected, AuditUnavailable, Z3Unavailable, OSError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
        except sqlite3.Error as exc:
            print(f"vibecheck: the job ledger {args.job_ledger} does not answer: {exc}", file=sys.stderr)
            return 9
        print(json.dumps({**job, "run_status": record["status"]}, ensure_ascii=False))
        if record["status"] == "FAILED":
            contacts = jobs_run.contacts_text(args.root, record)
            print(f"vibecheck: the target was NOT restored and the run is FAILED; tell the ROE's contacts now: {contacts}", file=sys.stderr)
        for resource in still_held:
            print(f"vibecheck: the database {resource} is not as it was before the job, or that is not known: it stays held, and no "
                  "other job or drill gets it until its infrastructure_owner releases it (run release-scope); tell the ROE's contacts "
                  f"now: {jobs_run.contacts_text(args.root, record)}", file=sys.stderr)
        reset_failed = any(e["event_type"] == "seed_reset_failed" and e["payload"].get("job_id") == args.job_id for e in writer.events())
        if reset_failed:
            print("vibecheck: the seeds could not be reset after the job: later jobs that use them are skipped", file=sys.stderr)
        stopped = next((e["payload"] for e in writer.events() if e["event_type"] == "stop_condition" and e["payload"].get("scope") != "job"
                        and e["payload"].get("job_id") == args.job_id), None)
        if stopped is not None:
            print(f"vibecheck: a stop condition ended the job ({stopped['condition']}: {stopped['detail']}): no other job of this run "
                  "runs, and it cannot go on yet (#307); abort it", file=sys.stderr)
        return 0 if job["status"] in ("EXECUTED", "RESTORED") and not reset_failed and stopped is None else 4
    elif args.command == "run" and args.action == "seed-threats":
        import json
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .errors import IntegrityError
        from .models import RecordInvalid
        from .runs.manifest import run_to_write, write_run
        from .runs.seeds import write_seed_threats

        manual = None
        if args.manual is not None:
            if any("=" not in m for m in args.manual):
                parser.error("--manual is REQUIREMENT_ID=REASON")
            manual = [{"requirement_id": m.partition("=")[0], "reason": m.partition("=")[2]} for m in args.manual]
        try:
            z3_key, _ = load_key(args.z3_key, parser)
            record = held.enter_context(run_to_write(args.run_path))
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            try:
                done = write_seed_threats(
                    args.root, writer, record, clusters=args.clusters, verdicts=args.verdicts, threats=args.threats, manual=manual,
                    out_dir=args.out_dir, at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    countersigner=LocalCountersigner(args.anchor_state, z3_key), allow_test_keys=args.allow_test_keys)
            finally:                    # a version whose line is in the log is named by the record, whatever stopped the seeds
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
        except IntegrityError as exc:       # the log does not verify: nothing is taken from it
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except (AnchorRejected, AuditUnavailable, Z3Unavailable, OSError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
        print(json.dumps(done, ensure_ascii=False))
        return 0
    elif args.command == "run" and args.action == "adjudicate":
        import json
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .errors import IntegrityError
        from .models import RecordInvalid, validate_record
        from .runs.b5 import adjudicate_b5
        from .runs.manifest import run_to_write, write_run

        try:
            z3_key, _ = load_key(args.z3_key, parser)
            record = held.enter_context(run_to_write(args.run_path))
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            parent_record = None
            if args.parent_run is not None:
                parent_record = json.loads(args.parent_run.read_text(encoding="utf-8"))
                validate_record("run", parent_record)
            try:
                done = adjudicate_b5(
                    args.root, writer, record, results=args.results, testcases=args.testcases, threats=args.threats,
                    inventory=args.inventory, out_dir=args.out_dir, at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    clusters=args.clusters, verdicts=args.verdicts, seed_threats=args.seed_threats,
                    parent=parent_record, parent_log=args.parent_audit_log, plans_dir=args.plans_dir,
                    parent_clusters_given=args.parent_clusters, parent_verdicts=args.parent_verdicts,
                    countersigner=LocalCountersigner(args.anchor_state, z3_key), allow_test_keys=args.allow_test_keys)
            finally:                    # a verdict whose line is in the log is named by the record, whatever stopped the next one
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
        except IntegrityError as exc:       # the log does not verify: nothing is taken from it
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except (AnchorRejected, AuditUnavailable, Z3Unavailable, OSError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
        print(json.dumps(done, ensure_ascii=False))
        for cid, waiting in done["waiting"].items():
            print(f"vibecheck: cluster {cid} has no verdict yet: the jobs {waiting} may still leave a result on it", file=sys.stderr)
        return 4 if done["waiting"] else 0
    elif args.command == "run" and args.action == "report":
        import json
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .errors import IntegrityError
        from .models import RecordInvalid
        from .runs.b6 import publish_b6_report
        from .runs.manifest import run_to_write, write_run

        try:
            z3_key, _ = load_key(args.z3_key, parser)
            record = held.enter_context(run_to_write(args.run_path))
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            try:
                done = publish_b6_report(
                    args.root, writer, record, report_id=args.report_id, results=args.results, testcases=args.testcases,
                    threats=args.threats, clusters=args.clusters, verdicts=args.verdicts, inventory=args.inventory,
                    out_dir=args.out_dir, report_dir=args.report_dir, at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    countersigner=LocalCountersigner(args.anchor_state, z3_key), allow_test_keys=args.allow_test_keys)
            finally:                    # the record is changed only once the end of the run is in the log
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
        except IntegrityError as exc:       # the log does not verify: nothing is taken from it
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except (AnchorRejected, AuditUnavailable, Z3Unavailable, OSError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
        print(json.dumps(done, ensure_ascii=False))
        return 0
    elif args.command == "run" and args.action in ("ownership-check", "restore-drill", "session-check"):
        import json
        import sqlite3

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .errors import IntegrityError
        from .executor import SignedRestoreScopes, StaleLease
        from .keys.registry import parse_dt
        from .models import RecordInvalid
        from .runs import execute_job as jobs_run
        from .runs import target_checks
        from .runs.manifest import run_to_write, write_run

        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")
        try:
            verifier = target_checks.configured_verifier() if args.action == "ownership-check" else None
            driver = target_checks.configured_drill_driver() if args.action == "restore-drill" else None
            sessions = target_checks.configured_sessions() if args.action == "session-check" else None
        except ValueError as exc:
            print(f"vibecheck: {exc}; nothing was written", file=sys.stderr)
            return 3
        if verifier is None and driver is None and sessions is None:
            print(f"vibecheck: run {args.action} has nothing that may touch the target: " + (
                "set VIBECHECK_Z3_SECRET_STORE and VIBECHECK_SCOPE_PROXY_PYTHON (docs/08 section 5.3)"
                if args.action != "restore-drill" else "set VIBECHECK_Z3_SECRET_STORE, VIBECHECK_Z3_SQL_DIR and VIBECHECK_Z3_SNAPSHOT_DIR (docs/08 section 5.3)")
                + "; nothing was written", file=sys.stderr)
            return 3
        try:
            z3_key, _ = load_key(args.z3_key, parser)
            record = held.enter_context(run_to_write(args.run_path))
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            z3 = LocalCountersigner(args.anchor_state, z3_key)
            at = _step_at(args.at, writer, countersigner=z3)
            if verifier is not None and args.action == "ownership-check":
                rows = target_checks.check_ownership(
                    args.root, writer, record, verifier=verifier, batch_id=args.step_id, out=args.out, at=at, z3_key=z3_key,
                    countersigner=z3, target_ids=args.target_ids, allow_test_keys=args.allow_test_keys)
            elif sessions is not None:
                rows = target_checks.check_sessions(
                    args.root, writer, record, checker=sessions, batch_id=args.step_id, out=args.out, at=at, z3_key=z3_key,
                    countersigner=z3, roles=args.roles, allow_test_keys=args.allow_test_keys)
            else:
                assert driver is not None
                with _telling_contacts(args.root, record):
                    rows = [target_checks.run_restore_drill(
                        args.root, writer, record, driver=driver, drill_id=args.step_id, out=args.out, at=at, z3_key=z3_key,
                        countersigner=z3, allow_test_keys=args.allow_test_keys, lease_seconds=target_checks.LEASE_SECONDS,
                        scopes=SignedRestoreScopes(args.job_ledger, lease_seconds=target_checks.LEASE_SECONDS, z3_key=z3_key))]
                if not rows[0].get("restored", True):   # told before anything else can fail
                    print("vibecheck: the drill's change was NOT put back, or that is not known; tell the ROE's contacts now: "
                          f"{jobs_run.contacts_text(args.root, record)}. The database stays held until its owner releases it (run "
                          "release-scope)", file=sys.stderr)
            write_run(args.run_path, record)
        except (RecordInvalid, ValueError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except (AuditConflict, StaleLease) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 7
        except IntegrityError as exc:       # the leases do not verify: nothing is taken from them
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except (AnchorRejected, AuditUnavailable, Z3Unavailable, OSError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
        except sqlite3.Error as exc:
            print(f"vibecheck: the job ledger {args.job_ledger} does not answer: {exc}", file=sys.stderr)
            return 9
        print(json.dumps(rows, ensure_ascii=False))
        return 0 if all(row["ok"] for row in rows) else 4
    elif args.command == "run" and args.action == "release-scope":
        import json
        import sqlite3
        from datetime import datetime, timezone

        from .audit import AuditConflict, AuditUnavailable
        from .errors import IntegrityError
        from .executor import SignedRestoreScopes, StaleLease
        from .runs.manifest import run_to_write
        from .runs.release_scope import release_scope
        from .runs.target_checks import LEASE_SECONDS

        signer_id, _, signer_key_path = args.signer.partition(":")
        if not signer_id or not signer_key_path:
            parser.error("--signer must be person_id:key_pem")
        try:
            if not args.job_ledger.exists():        # opening it would make an empty one
                raise FileNotFoundError(f"{args.job_ledger}: no such job ledger")
            z3_key, _ = load_key(args.z3_key, parser)
            signer_key, _ = load_key(Path(signer_key_path), parser)
            record = held.enter_context(run_to_write(args.run_path))
            signed = release_scope(
                args.root, record, SignedRestoreScopes(args.job_ledger, lease_seconds=LEASE_SECONDS, z3_key=z3_key),
                resource=args.resource, reason=args.reason, person_id=signer_id, key=signer_key, z3_key=z3_key,
                at=datetime.now(timezone.utc).isoformat(timespec="seconds"), allow_test_keys=args.allow_test_keys)
        except ValueError as exc:                   # StrictYAMLError and RecordInvalid are ValueErrors
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except (AuditConflict, StaleLease) as exc:  # RunBusy: another command works on the run
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 7
        except IntegrityError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 8
        except (AuditUnavailable, OSError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
        except sqlite3.Error as exc:
            print(f"vibecheck: the job ledger {args.job_ledger} does not answer: {exc}", file=sys.stderr)
            return 9
        print(json.dumps(signed, ensure_ascii=False))
    elif args.command == "run" and args.action == "claim":
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .keys.registry import parse_dt
        from .models import RecordInvalid
        from .runs.claim import claim_run
        from .runs.manifest import run_to_write, write_run

        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")
        parts = args.claimant.split(":", 2)
        if len(parts) != 3 or not all(parts):
            parser.error("--claimant must be person_id:role:key_pem")
        claim_id, claim_role, claim_key_path = parts[0], parts[1], Path(parts[2])
        try:
            z3_key, _ = load_key(args.z3_key, parser)
            claim_key, _ = load_key(claim_key_path, parser)
            record = held.enter_context(run_to_write(args.run_path))
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            z3 = LocalCountersigner(args.anchor_state, z3_key)
            at = _step_at(args.at, writer, countersigner=z3)   # #266: a step Z3 signed is held again at its time
            claim_run(writer, record, person_id=claim_id, role=claim_role, key=claim_key, at=at,
                      countersigner=z3, allow_test_keys=args.allow_test_keys)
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
            return 9
        except (AuditUnavailable, Z3Unavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
    elif args.command == "run" and args.action == "unsuspend":
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .keys.registry import parse_dt
        from .runs.manifest import run_to_write, write_run
        from .runs.resume import resume_suspended_run

        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")
        signer_id, _, signer_key_path = args.signer.partition(":")
        if not signer_id or not signer_key_path:
            parser.error("--signer must be person_id:key_pem")
        try:
            z3_key, _ = load_key(args.z3_key, parser)
            signer_key, _ = load_key(Path(signer_key_path), parser)
            record = held.enter_context(run_to_write(args.run_path))
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            z3 = LocalCountersigner(args.anchor_state, z3_key)
            at = _step_at(args.at, writer, countersigner=z3)   # #266: a step Z3 signed is held again at its time
            resume_suspended_run(args.root, writer, record, person_id=signer_id, key=signer_key, at=at,
                                 countersigner=z3,
                                 allow_test_keys=args.allow_test_keys)
            write_run(args.run_path, record)
        except ValueError as exc:                             # StrictYAMLError and RecordInvalid are ValueErrors
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except AuditConflict as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 7
        except (AnchorRejected, AuditUnavailable, Z3Unavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
    elif args.command == "run" and args.action == "expire":
        import json
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .keys.registry import parse_dt
        from .keys.yamlstrict import StrictYAMLError
        from .models import RecordInvalid
        from .ops import OpsError, expire_resumable_run
        from .runs.manifest import run_to_write, write_run

        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")
        try:
            z3_key, _ = load_key(args.z3_key, parser)
            record = held.enter_context(run_to_write(args.run_path))
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            z3 = LocalCountersigner(args.anchor_state, z3_key)
            at = _step_at(args.at, writer, countersigner=z3)   # #266: a step Z3 signed is held again at its time
            expire_resumable_run(
                args.root, writer, record, at=at, countersigner=z3,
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
            return 9
        except (AuditUnavailable, Z3Unavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
    elif args.command == "run" and args.action == "start":
        import json

        from .graph import start_run

        rs_res = start_run(
            state_dir=args.state_dir,
            run_id=args.run_id,
            engagement_path=args.engagement_path,
            key_registry_path=args.key_registry,
            toolkit_path=args.toolkit,
            repo_path=args.repo_path,
            repo_commit=args.repo_commit,
            root=args.root,
            config_dir=args.config_dir,
            trigger=args.trigger,
            pr_origin=args.pr_origin,
            run_kind=args.run_kind,
            signer_id=args.signer_id if args.sign else None,
            signer_key_path=args.signer_key_path if args.sign else None,
            allow_test_keys=args.allow_test_keys,
            plan=args.plan,
            at=args.at,
            countersigner=run_end_countersigner(args, parser),
        )
        if args.as_json:
            print(json.dumps(rs_res.to_dict(), ensure_ascii=False))
        else:
            stream = sys.stdout if rs_res.ok else sys.stderr
            print(f"vibecheck: {rs_res.message}", file=stream)
        return rs_res.exit_code
    elif args.command == "run" and args.action == "status":
        import json

        from .graph import get_run_status

        rst_res = get_run_status(
            state_dir=args.state_dir,
            run_id=args.run_id,
            use_status_exit_code=args.use_status_exit_code,
        )
        if args.as_json:
            print(json.dumps(rst_res.to_dict(), ensure_ascii=False))
        else:
            stream = sys.stdout if rst_res.ok else sys.stderr
            print(f"vibecheck: {rst_res.message}", file=stream)
        return rst_res.exit_code
    elif args.command == "run" and args.action == "abort":
        import json

        from .graph import abort_run

        ra_res = abort_run(
            state_dir=args.state_dir,
            run_id=args.run_id,
            reason=args.reason,
            signer_id=args.signer_id,
            signer_key_path=args.signer_key_path,
            key_registry_path=args.key_registry,
            allow_test_keys=args.allow_test_keys,
            countersigner=run_end_countersigner(args, parser),
            toolkit_path=args.toolkit,
        )
        if args.as_json:
            print(json.dumps(ra_res.to_dict(), ensure_ascii=False))
        else:
            stream = sys.stdout if ra_res.ok else sys.stderr
            print(f"vibecheck: {ra_res.message}", file=stream)
        return ra_res.exit_code
    elif args.command == "run" and args.action == "resume":
        import json

        from .gates import Approver
        from .graph import resume_run
        from .keys import crypto

        g1_approvers = []
        for spec in args.approver:
            parts = spec.split(":", 2)
            if len(parts) != 3 or not all(parts):
                parser.error("--approver must be person_id:role:key_pem")
            try:
                g1_approvers.append(Approver(parts[0], parts[1], crypto.load_private_pem(Path(parts[2]))))
            except Exception as exc:  # noqa: BLE001 - whatever makes the file no key
                print(f"vibecheck: the key of approver {parts[0]} cannot be read: {exc}", file=sys.stderr)
                return 6
        rr_res = resume_run(
            state_dir=args.state_dir,
            run_id=args.run_id,
            engagement_path=args.engagement_path,
            key_registry_path=args.key_registry,
            toolkit_path=args.toolkit,
            signer_id=args.signer_id if args.sign else None,
            signer_key_path=args.signer_key_path if args.sign else None,
            allow_test_keys=args.allow_test_keys,
            root=args.root,
            invariants=args.invariants,
            approvers=g1_approvers,
            at=args.at,
            countersigner=run_end_countersigner(args, parser),
        )
        if args.as_json:
            print(json.dumps(rr_res.to_dict(), ensure_ascii=False))
        else:
            stream = sys.stdout if rr_res.ok else sys.stderr
            print(f"vibecheck: {rr_res.message}", file=stream)
        return rr_res.exit_code
    elif args.command == "run" and args.action == "estimate":
        import json

        from .runs.estimate import estimate_run_cost

        models_p = args.models_path or (args.engagement_path.parent / "models.yaml")
        est_res = estimate_run_cost(
            engagement_path=args.engagement_path,
            models_path=models_p,
            repo_path=args.repo_path,
            repo_commit=args.repo_commit,
            slice_count_override=args.slice_count_override,
        )
        if args.as_json:
            print(json.dumps(est_res.to_dict(), ensure_ascii=False))
        else:
            stream = sys.stdout if est_res.ok else sys.stderr
            print(
                f"vibecheck: estimate slices={est_res.slice_count} cost=${est_res.estimated_cost_usd:.4f} "
                f"mode={est_res.pricing_mode} ok={est_res.ok}",
                file=stream,
            )
            for est_err in est_res.exceeded:
                print(f"  - {est_err}", file=sys.stderr)
        return est_res.exit_code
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
    elif args.command == "gate" and args.action == "open":
        from datetime import datetime, timezone

        from .audit import AuditConflict, AuditUnavailable, AuditWriter
        from .gates import open_gate
        from .keys import jsonstrict

        try:
            record = jsonstrict.loads(args.run_path.read_text(encoding="utf-8"))
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            at = args.at or datetime.now(timezone.utc).isoformat(timespec="seconds")
            print(open_gate(writer, record, gate=args.gate_name, gate_record_id=args.gate_record_id, at=at,
                            job_id=args.job_id))
        except (ValueError, AuditConflict, AuditUnavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
    elif args.command == "gate" and args.action in ("verify", "approve"):
        import json
        from datetime import datetime, timezone

        from .audit import AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable
        from .gates import Approver, anchored_decision_time, decide_g1, decide_gate, verify_g0a, verify_g0b
        from .keys import yamlstrict
        from .keys.registry import parse_dt
        from .keys.yamlstrict import StrictYAMLError
        from .models import RecordInvalid
        from .runs.atomic import write_text_atomic
        from .runs.manifest import run_to_write, write_run

        if args.at is not None and parse_dt(args.at) is None:
            parser.error(f"--at: not a valid RFC 3339 date-time with timezone offset: {args.at!r}")
        try:
            z3_key, _ = load_key(args.z3_key, parser)
            record = held.enter_context(run_to_write(args.run_path))
            writer = AuditWriter(args.audit_log, run_id=record["run_id"], engagement_id=record["engagement_id"],
                                 data_class=record["data_class"])
            # #266: a step Z3 signed is held again at its time; #269: a gate decided in the log, at the time it was
            z3 = LocalCountersigner(args.anchor_state, z3_key)
            at = _step_at(args.at, writer, countersigner=z3, decided_at=lambda: anchored_decision_time(
                args.root, writer, record, args.gate_record_id, allow_test_keys=args.allow_test_keys))
            if args.action == "verify":
                from .runs.regression import pin_plan, plan_to_pin
                verify = verify_g0b if args.gate_name == "G0b" else verify_g0a
                # #372: a regression run's log pins the plan of its draft after G0a (E-GATE-ORDER); a plan that is not
                # the one the run was made from refuses G0a before anything is written
                draft_plan = plan_to_pin(record, args.plans_dir) if args.gate_name == "G0a" else None
                gate_rec = verify(args.root, writer, record, gate_record_id=args.gate_record_id, opened_at=at, at=at,
                                  countersigner=z3, allow_test_keys=args.allow_test_keys)
                if draft_plan is not None and gate_rec["outcome"] == "VERIFIED":
                    write_text_atomic(args.out, json.dumps(gate_rec, ensure_ascii=False, indent=2) + "\n")
                    write_run(args.run_path, record)              # G0a is decided, whatever Z3 says of the plan next
                    pin_plan(writer, record, draft_plan, at=at, countersigner=z3)
            else:
                approvers = []
                for spec in args.approver:
                    parts = spec.split(":", 2)
                    if len(parts) != 3 or not all(parts):
                        parser.error("--approver must be person_id:role:key_pem")
                    ak, _ = load_key(Path(parts[2]), parser)
                    approvers.append(Approver(parts[0], parts[1], ak))
                from .models import validate_record
                source, parent_run = None, None
                if args.carry_from is not None:
                    source = json.loads(args.carry_from.read_text(encoding="utf-8"))
                    validate_record("gate-record", source)
                if args.gate_name == "G1":
                    if not args.invariants:
                        parser.error("--invariants is required when --gate=G1")
                    dec_doc = yamlstrict.load(args.decisions.read_text(encoding="utf-8")) if args.decisions is not None else None
                    if args.parent_run is not None:
                        parser.error("--parent-run is for --gate G3 with --carry-from")
                    gate_rec = decide_g1(args.root, writer, record, invariants=args.invariants, approvers=approvers,
                                         gate_record_id=args.gate_record_id, opened_at=at, at=at, countersigner=z3,
                                         allow_test_keys=args.allow_test_keys, decisions_doc=dec_doc, carry_from=source)
                else:
                    if args.carry_from is not None and args.gate_name != "G3":
                        parser.error("--carry-from is for --gate G1 and --gate G3")
                    if (args.carry_from is not None) != (args.parent_run is not None):
                        parser.error("a G3 that carries takes --carry-from and --parent-run together")
                    if args.parent_run is not None:
                        parent_run = json.loads(args.parent_run.read_text(encoding="utf-8"))
                        validate_record("run", parent_run)
                    if (args.gate_name in ("G2", "G3", "G4")) != bool(args.items):
                        parser.error("--item is required when --gate is G2, G3 or G4, and is for those gates only")
                    dec_doc = yamlstrict.load(args.decisions.read_text(encoding="utf-8")) if args.decisions is not None else None
                    gate_rec = decide_gate(
                        args.root, writer, record, gate=args.gate_name, approvers=approvers,
                        gate_record_id=args.gate_record_id, opened_at=at, at=at, countersigner=z3,
                        job_id=args.job_id, g4_gate_record_id=args.g4_gate_record_id, items=args.items,
                        decisions_doc=dec_doc, allow_test_keys=args.allow_test_keys, carry_from=source,
                        parent=parent_run,
                    )
            write_text_atomic(args.out, json.dumps(gate_rec, ensure_ascii=False, indent=2) + "\n")
            write_run(args.run_path, record)
            if args.action == "verify" and gate_rec["outcome"] != "VERIFIED":
                return 4
            if args.action == "verify" and record["status"] != "RUNNING":
                # G0b VERIFIED outside the ROE's validity or testing windows: the run is SUSPENDED (docs/02 section 1.4)
                print(f"vibecheck: run {record['run_id']} is {record['status']}: {record['status_reason']}", file=sys.stderr)
                return 5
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
            return 9
        except (AuditUnavailable, Z3Unavailable) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 9
    elif args.command == "gate" and args.action == "show":
        import json

        from .gates import GateService

        gs_res = GateService(args.state_dir).show_gate(args.gate_id, out_dir=args.out_dir)
        if args.as_json:
            print(json.dumps(gs_res.to_dict(), ensure_ascii=False))
        else:
            stream = sys.stdout if gs_res.ok else sys.stderr
            print(f"vibecheck: {gs_res.message}", file=stream)
        return gs_res.exit_code
    elif args.command == "gate" and args.action == "reject":
        import json

        from .gates import GateService

        gr_res = GateService(args.state_dir).reject_gate(
            gate_id=args.gate_id,
            reason=args.reason,
            signer_id=args.signer_id,
            signer_key_path=args.signer_key_path,
            key_registry_path=args.key_registry,
            at=args.at,
            allow_test_keys=args.allow_test_keys,
        )
        if args.as_json:
            print(json.dumps(gr_res.to_dict(), ensure_ascii=False))
        else:
            stream = sys.stdout if gr_res.ok else sys.stderr
            print(f"vibecheck: {gr_res.message}", file=stream)
        return gr_res.exit_code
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
    elif args.command == "report" and args.action == "show":
        import json

        from .reporter import show_report_for_run

        rsh_res = show_report_for_run(args.state_dir, args.run_id)
        if args.as_json:
            print(json.dumps(rsh_res.to_dict(), ensure_ascii=False))
        else:
            stream = sys.stdout if rsh_res.ok else sys.stderr
            print(f"vibecheck: {rsh_res.message}", file=stream)
        return rsh_res.exit_code
    elif args.command == "report" and args.action == "export":
        import json

        from .reporter import export_report_for_run

        rexp_res = export_report_for_run(
            state_dir=args.state_dir,
            run_id=args.run_id,
            fmt=args.fmt,
            out_dir=args.out_dir,
            include_rejected=args.include_rejected,
            include_pass=args.include_pass,
        )
        if args.as_json:
            print(json.dumps(rexp_res.to_dict(), ensure_ascii=False))
        else:
            stream = sys.stdout if rexp_res.ok else sys.stderr
            print(f"vibecheck: {rexp_res.message}", file=stream)
        return rexp_res.exit_code
    elif args.command == "report" and args.action == "publish":
        import json
        from dataclasses import replace

        from .keys import yamlstrict
        from .policy import verify_engagement
        from .reporter import publish_report

        run_dir = Path(args.state_dir) / "runs" / args.run_id
        snap_path = run_dir / "run.json"
        if not snap_path.is_file():
            print(f"vibecheck: run {args.run_id!r} not found", file=sys.stderr)
            return 6
        if not args.engagement_path.is_file():
            print(f"vibecheck: engagement file not found: {args.engagement_path}", file=sys.stderr)
            return 6
        # #214: `publishing.enabled` is read from an engagement whose signatures verify, never from a bare file.
        pub_ev = verify_engagement(
            args.engagement_path,
            registry_path=args.key_registry,
            toolkit_path=args.toolkit,
            at=args.at,
            allow_test_keys=args.allow_test_keys,
        )
        if not pub_ev.ok:
            if args.as_json:
                print(json.dumps({"ok": False, "exit_code": pub_ev.exit_code, "run_id": args.run_id,
                                  "message": "engagement verification failed", "problems": list(pub_ev.problems)},
                                 ensure_ascii=False))
            else:
                print(f"vibecheck: engagement verification failed: {'; '.join(pub_ev.problems)}", file=sys.stderr)
            return pub_ev.exit_code
        run_rec = dict(json.loads(snap_path.read_text(encoding="utf-8")))
        eng_doc = dict(yamlstrict.load(args.engagement_path.read_text(encoding="utf-8")) or {})
        clusters_p = run_dir / "clusters.json"
        verdicts_p = run_dir / "verdicts.json"
        absent_p = run_dir / "absent_fingerprints.json"
        clusters_list = list(json.loads(clusters_p.read_text(encoding="utf-8"))) if clusters_p.is_file() else []
        verdicts_list = list(json.loads(verdicts_p.read_text(encoding="utf-8"))) if verdicts_p.is_file() else []
        absent_list = list(json.loads(absent_p.read_text(encoding="utf-8"))) if absent_p.is_file() else []
        existing_map: dict[str, int] = {}
        if args.existing_issues_path is not None and args.existing_issues_path.is_file():
            existing_map = {str(k): int(v) for k, v in json.loads(args.existing_issues_path.read_text(encoding="utf-8")).items()}
        pub_res = publish_report(
            run_record=run_rec,
            engagement=eng_doc,
            clusters=clusters_list,
            verdicts=verdicts_list,
            existing_issues_by_fingerprint=existing_map,
            absent_fingerprints=absent_list,
            dry_run=args.dry_run,
        )
        if pub_res.ok and not args.dry_run:
            # #214: no publishing client is connected to this command (docs/08 section 4.2), so nothing was sent. It says
            # so and exits 9 (a dependency is unavailable); exit 0 is for a run whose actions reached the platform.
            pub_res = replace(
                pub_res, ok=False, exit_code=PUBLISH_NOT_CONNECTED_EXIT,
                message=f"not published: {len(pub_res.actions)} action(s) planned, {len(pub_res.blocked_items)} blocked; "
                        "this command has no publishing client yet (use --dry-run to list the actions)",
            )
        if args.as_json:
            print(json.dumps(pub_res.to_dict(), ensure_ascii=False))
        else:
            stream = sys.stdout if pub_res.ok else sys.stderr
            print(f"vibecheck: {pub_res.message}", file=stream)
        return pub_res.exit_code
    elif args.command == "feedback" and args.action == "add":
        import json

        from .errors import PolicyDenied
        from .reporter import create_signed_feedback

        if not args.sign_key.is_file():
            print(f"vibecheck: signing key not found: {args.sign_key}", file=sys.stderr)
            return 4
        try:
            fb_doc = create_signed_feedback(
                feedback_id=args.feedback_id,
                engagement_id=args.engagement_id,
                run_id=args.run_id,
                cluster_id=args.cluster_id,
                fingerprint=args.fingerprint,
                label=args.label,
                reason=args.reason,
                signer_id=args.signer_id,
                signer_role=args.signer_role,
                private_key_path=args.sign_key,
                duplicate_of=args.duplicate_of,
                assurance_profile=args.assurance_profile,
                signed_at=args.signed_at,
                out_path=args.out_path,
            )
        except PolicyDenied as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 5
        except ValueError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        if args.as_json or args.out_path is None:
            print(json.dumps(fb_doc, ensure_ascii=False))
        else:
            print(f"vibecheck: wrote signed feedback {fb_doc['feedback_id']} to {args.out_path}")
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
    elif args.command == "keys" and args.action == "verify":
        import json

        from .config import verify_key_registry

        kv_res = verify_key_registry(args.registry_path, args.toolkit, allow_test_keys=args.allow_test_keys)
        if args.as_json:
            print(json.dumps(kv_res.to_dict(), ensure_ascii=False))
        else:
            if kv_res.ok:
                print(f"OK: {args.registry_path} verified")
            else:
                for p in kv_res.problems:
                    print(f"FAIL: {p}", file=sys.stderr)
        return kv_res.exit_code
    elif args.command == "keys" and args.action == "show":
        import json

        from .config import show_keys
        from .keys.yamlstrict import StrictYAMLError
        from .models import RecordInvalid

        try:
            entries = show_keys(args.registry_path, person_id=args.person_id, fingerprint=args.fingerprint)
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except (StrictYAMLError, RecordInvalid, ValueError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 4
        if not entries:
            return 6
        if args.as_json:
            print(json.dumps(entries, ensure_ascii=False))
        else:
            for e in entries:
                status = f"REVOKED({e['revocation_reason']})" if e.get("revoked_at") else "ACTIVE"
                print(f"{e['person_id']} {e['fingerprint']} roles={','.join(e.get('roles', []))} {status}")
        return 0
    elif args.command == "keys" and args.action == "fingerprint":
        import json

        from .config import pubkey_fingerprint

        try:
            fp_val = pubkey_fingerprint(args.pubkey_path)
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except ValueError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        if args.as_json:
            print(json.dumps({"fingerprint": fp_val}, ensure_ascii=False))
        else:
            print(fp_val)
        return 0
    elif args.command == "config" and args.action == "validate":
        import json

        from .config import validate_config_dir

        cv_res = validate_config_dir(args.config_dir, allow_test_keys=args.allow_test_keys)
        if args.as_json:
            print(json.dumps(cv_res.to_dict(), ensure_ascii=False))
        else:
            if cv_res.ok:
                print(f"OK: {args.config_dir} validated")
            else:
                for p in cv_res.problems:
                    print(f"FAIL: {p}", file=sys.stderr)
        return cv_res.exit_code
    elif args.command == "sign":
        import json

        from .keys.yamlstrict import StrictYAMLError
        from .policy import sign_document_file
        from .runs.atomic import write_text_atomic

        try:
            sk, _ = load_key(args.key_path, parser)
            sig_obj = sign_document_file(args.doc_path, signer=args.signer, key=sk, allow_test_keys=args.allow_test_keys)
        except FileNotFoundError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 6
        except (StrictYAMLError, ValueError) as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 3
        rendered = json.dumps(sig_obj, ensure_ascii=False, indent=2) + "\n"
        if args.out is not None:
            write_text_atomic(args.out, rendered)
        if args.as_json or args.out is None:
            print(json.dumps(sig_obj, ensure_ascii=False))
        return 0
    elif args.command == "engagement" and args.action == "verify":
        import json

        from .policy import verify_engagement

        ev_res = verify_engagement(
            args.engagement_path,
            registry_path=args.key_registry,
            toolkit_path=args.toolkit,
            at=args.at,
            allow_test_keys=args.allow_test_keys,
        )
        if args.as_json:
            print(json.dumps(ev_res.to_dict(), ensure_ascii=False))
        else:
            if ev_res.ok:
                print(f"OK: {args.engagement_path} verified")
            else:
                for p in ev_res.problems:
                    print(f"FAIL: {p}", file=sys.stderr)
        return ev_res.exit_code
    elif args.command == "roe" and args.action == "verify":
        import json

        from .policy import verify_roe

        rv_res = verify_roe(
            args.roe_path,
            engagement_path=args.engagement_path,
            registry_path=args.key_registry,
            toolkit_path=args.toolkit,
            tools_path=args.tools_path,
            licenses_path=args.licenses_path,
            seed_manifest_path=args.seed_manifest_path,
            models_path=args.models_path,
            at=args.at,
            check_window=True,
            allow_test_keys=args.allow_test_keys,
        )
        if args.as_json:
            print(json.dumps(rv_res.to_dict(), ensure_ascii=False))
        else:
            if rv_res.ok:
                print(f"OK: {args.roe_path} verified")
            else:
                for p in rv_res.problems:
                    print(f"FAIL: {p}", file=sys.stderr)
            for note in rv_res.skipped:
                print(f"NOTE: {note}", file=sys.stderr)
        return rv_res.exit_code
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
    elif args.command == "calibrate" and args.action == "run":
        import json

        from .calibration import evaluate_calibration_metrics
        from .keys import yamlstrict

        cfg_doc = yamlstrict.load(args.config_path.read_text(encoding="utf-8"))
        if not isinstance(cfg_doc, dict):
            print("vibecheck: calibration config must be a YAML/JSON mapping", file=sys.stderr)
            return 3
        crun_res = evaluate_calibration_metrics(
            calibration_id=str(cfg_doc.get("calibration_id", "cal-default")),
            corpus_samples=list(cfg_doc.get("samples", [])),
            preregistered_at=cfg_doc.get("preregistered_at"),
            split=args.split,
            state_dir=args.state_dir,
            at=args.at,
            min_disputed=int(cfg_doc.get("min_disputed", 30)),
            min_votes_per_bucket=int(cfg_doc.get("min_votes_per_bucket", 20)),
        )
        if args.as_json:
            print(json.dumps(crun_res.to_dict(), ensure_ascii=False))
        else:
            print(f"vibecheck: {crun_res.message}", file=sys.stdout if crun_res.ok else sys.stderr)
        return crun_res.exit_code
    elif args.command == "calibrate" and args.action == "rerun-minimal":
        import json

        from .calibration import run_minimal_rerun

        crr_res = run_minimal_rerun(
            model_key=args.model_key,
            calibration_path=args.calibration_path,
        )
        if args.as_json:
            print(json.dumps(crr_res.to_dict(), ensure_ascii=False))
        else:
            print(f"vibecheck: {crr_res.message}", file=sys.stdout if crr_res.ok else sys.stderr)
        return crr_res.exit_code
    elif args.command == "calibrate" and args.action == "check":
        import json

        from .calibration import check_calibration_validity

        cchk_res = check_calibration_validity(
            models_path=args.models_path,
            calibration_path=args.calibration_path,
            at=args.at,
        )
        if args.as_json:
            print(json.dumps(cchk_res.to_dict(), ensure_ascii=False))
        else:
            print(f"vibecheck: {cchk_res.message}", file=sys.stdout if cchk_res.ok else sys.stderr)
        return cchk_res.exit_code
    elif args.command == "calibrate" and args.action == "report":
        import json

        from .calibration import load_calibration_report

        crep_res = load_calibration_report(args.state_dir, args.calibration_id)
        if not crep_res.ok:
            print(f"vibecheck: {crep_res.message}", file=sys.stderr)
            return crep_res.exit_code
        if args.fmt == "json":
            print(json.dumps(crep_res.data, ensure_ascii=False, indent=2))
        else:
            d = crep_res.data or {}
            print(f"# Calibration Report: {d.get('calibration_id')}\n- split: {d.get('split')}\n- passed: {d.get('passed')}")
        return 0
    elif args.command == "selftest" and args.action == "run":
        import json

        from .selftest import run_selftest, write_selftest_report

        items_list = [s.strip() for s in args.items.split(",") if s.strip()]
        try:
            st_report = run_selftest(items_list, milestone=args.milestone, trigger=args.trigger, at=args.at)
            write_selftest_report(args.out, st_report)
        except ValueError as exc:
            print(f"vibecheck: {exc}", file=sys.stderr)
            return 2
        if args.as_json:
            print(json.dumps(st_report, ensure_ascii=False))
        else:
            print(f"selftest {st_report['report_id']}: overall_passed={st_report['overall_passed']} -> {args.out}")
        return 0 if st_report["overall_passed"] else 10
    elif args.command == "db" and args.action == "migrate":
        import json

        from .store import MIGRATIONS_DIR, apply_migrations

        dbm_dir = args.migrations_dir if args.migrations_dir is not None else MIGRATIONS_DIR
        dbm_res = apply_migrations(args.db_path, migrations_dir=dbm_dir, at=args.at)
        if args.as_json:
            print(json.dumps(dbm_res.to_dict(), ensure_ascii=False))
        else:
            print(f"vibecheck: {dbm_res.message}", file=sys.stdout if dbm_res.ok else sys.stderr)
        return dbm_res.exit_code
    elif args.command == "mvp0a" and args.action in ("scan", "web"):
        import importlib
        import json

        try:
            mvp_mod = importlib.import_module("vchlib.mvp0a")
            request = mvp_mod.ScanRequest(
                args.work_dir, args.repo_dir, args.commit, args.out_dir,
                args.package_snapshot, args.advisory_snapshot, args.build_provenance,
            )
            if args.action == "web":
                web_mod = importlib.import_module("vchlib.mvp0a_web")
                return int(web_mod.serve(request, open_browser=not args.no_open))
            outcome = mvp_mod.scan(request)
            if args.as_json:
                print(json.dumps(outcome.status, ensure_ascii=True))
            elif outcome.directory is None:
                print(f"vibecheck mvp0a: {outcome.status['status']} ({outcome.status.get('reason', '')})")
            else:
                print(f"vibecheck mvp0a: {outcome.status['status']}, {outcome.status.get('finding_count', 0)} findings -> {outcome.directory}")
            return int(outcome.code)
        except ImportError:
            from .models import RecordInvalid
            from .runs.w0_w1_builtin import run_mvp0a_builtin

            try:
                mvp_status = run_mvp0a_builtin(
                    repo_dir=args.repo_dir,
                    out_dir=args.out_dir,
                    commit=args.commit,
                    build_provenance=args.build_provenance,
                )
            except (RecordInvalid, ValueError) as exc:
                print(f"vibecheck: {exc}", file=sys.stderr)
                return 3
            except FileNotFoundError as exc:
                print(f"vibecheck: {exc}", file=sys.stderr)
                return 6
            if args.action == "web":
                report_url = (args.out_dir / "index.html").resolve().as_uri()
                print(report_url)
                if not args.no_open:
                    import webbrowser

                    webbrowser.open(report_url)
                return 0
            if args.as_json:
                print(json.dumps(mvp_status, ensure_ascii=True))
            else:
                print(f"vibecheck mvp0a: {mvp_status['status']}, {mvp_status['finding_count']} findings -> {args.out_dir}")
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
