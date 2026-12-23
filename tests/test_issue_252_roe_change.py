# SPDX-License-Identifier: Apache-2.0
"""A run resumed under a new ROE is validated as a whole (#252; docs/02 and docs/06, the ROE running out while a run is
under way).

A run whose ROE runs out is SUSPENDED; it goes on under a newly signed ROE that G0b verifies again. One run is thus
covered by two ROEs one after the other. Before, the bundle had one roe.yaml and the validator checked every gate record
of the run against it: the G0b records written under the first ROE were E-DERIVED (three times each), and a G3 decided
under the first ROE was judged by the second (E-GATE-ROE-VALIDITY, E-GATE-ROE-APPROVER).

Now every G0b keeps the ROE it read, by its content hash, beside roe.yaml (roe-archive/<hex>.yaml, gates.writer.
archive_roe), and the validator judges each record by the ROE it was decided under (vchlib derive.Index.roe_of, roe_at).
The oracle is the reference validator on the bundle the run was written into.
"""

from test_g0b_gate_writer import new_bundle, reason_of, rewrite, summary
from test_issue_232_roe_rules import set_in
from test_roe_gate_approver_check import ERIN, FRANK, decide, verified
from test_run_unsuspend import ROE, ROE_SIGNERS, resume

from vibecheck.keys import yamlstrict
from vibecheck.keys.canonical import content_hash

FIRST_ENDS = "2026-10-12T23:59:59+08:00"               # the first ROE runs out on Monday night
G3_AT = "2026-10-12T22:00:00+08:00"                    # Monday, in the window, under the first ROE
TUESDAY_G0A, TUESDAY_G0B = "2026-10-13T20:10:00+08:00", "2026-10-13T20:20:00+08:00"
RESUME, AGAIN_G0A, AGAIN_G0B = "2026-10-13T20:30:00+08:00", "2026-10-13T20:31:00+08:00", "2026-10-13T20:40:00+08:00"
G4_AT = "2026-10-13T21:00:00+08:00"                    # Tuesday, under the second ROE
ROE_CODES = {"E-DERIVED", "E-GATE-ROE-VALIDITY", "E-GATE-ROE-APPROVER", "E-GATE-G0-VERIFY", "E-GATE-G0-APPROVERS",
             "E-ROE-ARCHIVE", "E-SIG-MISSING", "E-SIG-EXTRA", "E-G5-WINDOW", "E-RESULT-WINDOW", "E-RUN-WINDOW"}
STARTS_TUESDAY = lambda doc: doc["validity"].__setitem__("not_before", "2026-10-13T00:00:00+08:00")  # noqa: E731
WITHOUT_ERIN = lambda doc: doc.__setitem__(  # noqa: E731
    "gate_approvers", [a for a in doc["gate_approvers"] if a["person_id"] != "erin"])


def archived(root):
    return root / "docs" / "examples" / "roe-archive"


class Resumed:
    """G3 under the first ROE; G0b on Tuesday finds it run out (SUSPENDED); the second ROE is signed, the run resumed,
    G0a and G0b verified again."""

    def __init__(self, tmp_path, change=lambda doc: None):
        self.root = new_bundle(tmp_path)
        rewrite(self.root / ROE, set_in("validity", "not_after", value=FIRST_ENDS), ROE_SIGNERS)
        self.run = run = verified(tmp_path, root=self.root, threat_accepted=False)   # its own G3, under the first ROE
        self.first = run.record["roe_ref"]
        g3 = decide(run, "G3", ERIN, FRANK, at=G3_AT)
        assert not isinstance(g3, Exception), g3
        self.before = set(run.errors())                # the G3 fixture's own (no threat model, no testcase)

        run.g0a_again(TUESDAY_G0A, gate_record_id="GR-G0a-tue")
        self.expired = run.g0b(at=TUESDAY_G0B, gate_record_id="GR-G0b-tue")
        assert summary(run, self.expired) == ("EXPIRED", "needs_info", "SUSPENDED"), reason_of(self.expired)

        def second(doc):
            doc["validity"]["not_after"] = "2026-10-31T23:59:59+08:00"
            change(doc)
        rewrite(self.root / ROE, second, ROE_SIGNERS)
        resume(run, at=RESUME)
        run.g0a_again(AGAIN_G0A, gate_record_id="GR-G0a-v2")
        self.again = run.g0b(at=AGAIN_G0B, gate_record_id="GR-G0b-v2")
        assert summary(run, self.again) == ("VERIFIED", "accept", "RUNNING"), reason_of(self.again)
        assert run.record["roe_ref"] != self.first

    def new_errors(self):
        """What the validator reports now that it did not before the ROE changed."""
        return [e for e in self.run.errors() if e not in self.before]

    def first_copy(self):
        return archived(self.root) / f"{self.first.removeprefix('sha256:')}.yaml"


# ------------------------------------------------------------------ G0b keeps the ROE it read

def test_every_g0b_keeps_the_roe_it_read_by_its_hash(tmp_path):
    resumed = Resumed(tmp_path)
    second = resumed.run.record["roe_ref"]
    assert archived(resumed.root).is_dir(), "no G0b kept the ROE it read"
    kept = {p.name: content_hash(yamlstrict.load(p.read_text(encoding="utf-8"))) for p in archived(resumed.root).iterdir()}
    # the first ROE: by the VERIFIED G0b of Monday and the EXPIRED one of Tuesday; the second by the G0b after the resume
    assert kept == {f"{h.removeprefix('sha256:')}.yaml": h for h in (resumed.first, second)}
    assert resumed.expired["artifact"]["sha256"] == resumed.first
    # the bytes kept are the bytes read
    assert (archived(resumed.root) / f"{second.removeprefix('sha256:')}.yaml").read_bytes() == (resumed.root / ROE).read_bytes()


def test_the_archive_keeps_the_bytes_of_a_crlf_checkout(tmp_path):
    """A Windows checkout has roe.yaml with CRLF line ends: the archive is those bytes, not the text read back."""
    root = new_bundle(tmp_path)
    roe = root / ROE
    roe.write_bytes(roe.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    run = verified(tmp_path, root=root, threat_accepted=False)
    kept = archived(root) / f"{run.record['roe_ref'].removeprefix('sha256:')}.yaml"
    assert kept.is_file(), "no G0b kept the ROE it read"
    assert kept.read_bytes() == roe.read_bytes() and b"\r\n" in kept.read_bytes()


def test_a_g0b_refuses_when_the_copy_of_the_roe_it_reads_was_changed(tmp_path):
    resumed = Resumed(tmp_path)
    run = resumed.run
    second = run.record["roe_ref"]
    copy = archived(resumed.root) / f"{second.removeprefix('sha256:')}.yaml"
    copy.write_text(resumed.first_copy().read_text(encoding="utf-8"), encoding="utf-8")   # the first ROE under its name
    run.g0a_again("2026-10-13T21:30:00+08:00", gate_record_id="GR-G0a-later")
    logged, record = run.log.read_bytes(), list(run.record["gate_records"])
    why = run.g0b(at="2026-10-13T21:40:00+08:00", gate_record_id="GR-G0b-later", refusal="not the ROE it is named after")
    assert "not the ROE it is named after" in why
    assert run.log.read_bytes() == logged and run.record["gate_records"] == record


# ------------------------------------------------------------------ the validator judges each record by its ROE

def test_the_g0b_records_of_the_first_roe_still_validate(tmp_path):
    """The second ROE changes only the validity: nothing written under the first is wrong."""
    assert Resumed(tmp_path).new_errors() == []


def test_a_g3_decided_under_the_first_roe_is_judged_by_its_validity(tmp_path):
    """The second ROE starts on Tuesday; G3 was decided on Monday, inside the first ROE's validity."""
    assert Resumed(tmp_path, STARTS_TUESDAY).new_errors() == []


def test_a_g3_decided_under_the_first_roe_is_judged_by_its_approvers(tmp_path):
    """The second ROE no longer names erin, who approved G3 under the first."""
    assert Resumed(tmp_path, WITHOUT_ERIN).new_errors() == []


def test_a_decision_after_the_resume_is_judged_by_the_second_roe(tmp_path):
    """G4 on Tuesday under the second ROE, which starts on Tuesday: in its validity, by a person it names."""
    resumed = Resumed(tmp_path, STARTS_TUESDAY)
    g4 = decide(resumed.run, "G4", ERIN, at=G4_AT)
    assert not isinstance(g4, Exception), g4
    assert [e for e in resumed.new_errors() if e[0] in ROE_CODES] == []


def test_without_the_archived_roe_the_first_segment_is_judged_by_roe_yaml(tmp_path):
    """The archive is what fixes it: taken away, the reproduction of #252 comes back."""
    resumed = Resumed(tmp_path, WITHOUT_ERIN)
    resumed.first_copy().unlink()
    codes = sorted(code for code, *_ in resumed.new_errors())
    assert codes == ["E-DERIVED"] * 6 + ["E-GATE-ROE-APPROVER"]


def test_an_archived_roe_under_another_roes_name_is_reported(tmp_path):
    """The second ROE copied under the first's name: the archive does not say what it holds, and the first ROE's
    records are not judged by it (the records name the first, which the bundle no longer has)."""
    resumed = Resumed(tmp_path, WITHOUT_ERIN)
    resumed.first_copy().write_text((resumed.root / ROE).read_text(encoding="utf-8"), encoding="utf-8")
    errors = resumed.new_errors()
    assert ("E-ROE-ARCHIVE", f"docs/examples/roe-archive/{resumed.first_copy().name}") in [e[:2] for e in errors]
    assert {code for code, *_ in errors} >= {"E-ROE-ARCHIVE", "E-DERIVED", "E-GATE-ROE-APPROVER"}


def test_an_archived_roe_of_another_engagement_is_reported(tmp_path):
    resumed = Resumed(tmp_path)
    other = resumed.first_copy().with_name("other.yaml")
    other.write_text(resumed.first_copy().read_text(encoding="utf-8"), encoding="utf-8")
    rewrite(other, set_in("engagement", "id", value="eng-another"), ROE_SIGNERS)
    named = other.with_name(f"{content_hash(yamlstrict.load(other.read_text(encoding='utf-8'))).removeprefix('sha256:')}.yaml")
    other.rename(named)
    errors = [e for e in resumed.new_errors() if e[0] == "E-ROE-ARCHIVE"]
    assert [e[1] for e in errors] == [f"docs/examples/roe-archive/{named.name}"] and "eng-another" in errors[0][2]


def test_a_roe_signed_after_the_runs_last_g0b_leaves_the_run_valid(tmp_path):
    """roe.yaml is replaced again after the run's last G0b (a third ROE, no G0b has read it): the run's roe_ref is the
    ROE its last G0b read, which the archive keeps, and its records are judged as before."""
    resumed = Resumed(tmp_path, WITHOUT_ERIN)
    rewrite(resumed.root / ROE, set_in("validity", "not_after", value="2026-10-30T23:59:59+08:00"), ROE_SIGNERS)
    assert content_hash(yamlstrict.load((resumed.root / ROE).read_text(encoding="utf-8"))) != resumed.run.record["roe_ref"]
    assert resumed.new_errors() == []
