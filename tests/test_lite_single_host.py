# SPDX-License-Identifier: Apache-2.0
"""The Lite single-host deployment profile (docs/09 BL-70, design decision D10 of the 2026-11-22 review).

Review r14 found that Lite, the default entry of MVP-0, could not start on one development machine under the rules written
for the three-zone deployment (KMS, a production root key, a countersigner under another OS user, gVisor, Postgres, a
package mirror) and left the profile "to be specified". It is specified now (docs/08 section 11.20):

  - engagement.deployment_profile: three_zone (default) or single_host; single_host only with assurance_profile lite and an
    acknowledged role_consolidation, and white-box only (E-ENG-DEPLOYMENT);
  - a single-host run's anchors are countersigned by the operator's own process (a local anchor), so the report manifest
    says audit_anchor: local; every other report says countersigned (E-REPORT-ANCHOR). team / full keep the Z3 countersign;
  - `vibecheck init` and the six deployment decisions are written down in docs/07 section 1.3 and docs/08 section 11.20.

Each test failed before the change and passes after it (tests/mutations/lite_single_host.json); see CONTRIBUTING.md.
There is no complete signed single-host example bundle: the tests rewrite the lite variant and assert the two rules."""
import json
import pathlib

import pytest
import yaml
from jsonschema import Draft202012Validator

from conftest import doc, unquarantined
from vchlib import checks_engagement, report
from vchlib.bundle import load_variant
from vchlib.checks import run_all
from vchlib.checks_audit import g_audit
from vchlib.context import Ctx

ROOT = pathlib.Path(__file__).resolve().parents[1]
RM = "report-manifest.example.json"


def text(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def lite_base():
    return load_variant(ROOT, "lite")


@pytest.fixture
def lite(lite_base):
    return lite_base.clone()


def msgs(b, code):
    return [i.msg for i in run_all(b).errors if i.code == code]


def single_host(bundle, white_box_only=True):
    """The bundle as a single-host engagement; with white_box_only its black-box gate records are removed."""
    doc(bundle, "engagement.yaml").data["deployment_profile"] = "single_host"
    doc(bundle, RM).data["audit_anchor"] = "local"
    if white_box_only:
        bundle.docs[:] = [d for d in bundle.docs if not (d.kind == "gate-record" and d.data.get("gate") in report.ROE_GATES)]
    return bundle


# ================================================================ the examples
def test_the_examples_are_three_zone_and_countersigned(b, lite_base):
    for bundle in (b, lite_base):
        assert "deployment_profile" not in doc(bundle, "engagement.yaml").data
        assert checks_engagement.deployment(Ctx(bundle)) == "three_zone"
        assert doc(bundle, RM).data["audit_anchor"] == "countersigned"
        assert checks_engagement.deployment_problems(Ctx(bundle)) == []
    assert run_all(b).errors == [] and run_all(lite_base).errors == []


# ================================================================ E-ENG-DEPLOYMENT
def test_a_white_box_lite_engagement_may_be_single_host(lite):
    single_host(lite)
    assert checks_engagement.deployment(Ctx(lite)) == "single_host"
    assert checks_engagement.deployment_problems(Ctx(lite)) == []
    assert msgs(lite, "E-ENG-DEPLOYMENT") == [] and msgs(lite, "E-REPORT-ANCHOR") == []
    assert "E-SCHEMA" not in {i.code for i in run_all(lite).errors if "engagement.yaml" in i.where or RM in i.where}


@pytest.mark.parametrize("profile", ["team", "full"])
def test_single_host_is_refused_outside_lite(b, profile):
    doc(b, "engagement.yaml").data["assurance_profile"] = profile
    single_host(b)
    assert any(f"only allowed with assurance_profile lite (got {profile})" in m for m in msgs(b, "E-ENG-DEPLOYMENT"))


def test_single_host_needs_the_acknowledged_role_consolidation(lite):
    single_host(lite)
    doc(lite, "engagement.yaml").data["role_consolidation"]["acknowledged"] = False
    assert any("needs an acknowledged role_consolidation" in m for m in msgs(lite, "E-ENG-DEPLOYMENT"))


def test_single_host_is_white_box_only(lite):
    single_host(lite, white_box_only=False)
    got = msgs(lite, "E-ENG-DEPLOYMENT")
    assert any("white-box only, but the bundle has G0b, G3, G4 records" in m for m in got), got
    # one black-box gate is enough, and the white-box gates are not counted
    single_host(lite)
    assert msgs(lite, "E-ENG-DEPLOYMENT") == []
    assert {d.data["gate"] for d in lite.docs if d.kind == "gate-record"} >= {"G0a", "G1", "G2"}


def test_the_schema_knows_the_two_profiles(lite):
    s = json.loads(text("docs/schemas/engagement.schema.json"))
    assert s["properties"]["deployment_profile"]["enum"] == ["three_zone", "single_host"]
    assert "deployment_profile" not in s["required"]
    doc(lite, "engagement.yaml").data["deployment_profile"] = "laptop"
    assert "E-SCHEMA" in run_all(lite).codes()


# ================================================================ E-REPORT-ANCHOR
def test_a_single_host_report_says_local_anchor(lite):
    single_host(lite)
    doc(lite, RM).data["audit_anchor"] = "countersigned"
    assert msgs(lite, "E-REPORT-ANCHOR") == ["audit_anchor must be 'local' for deployment_profile single_host, not 'countersigned'"]


@pytest.mark.parametrize("which", ["main", "lite"])
def test_a_three_zone_report_cannot_say_local(b, lite, which):
    bundle = b if which == "main" else lite
    doc(bundle, RM).data["audit_anchor"] = "local"
    assert msgs(bundle, "E-REPORT-ANCHOR") == ["audit_anchor must be 'countersigned' for deployment_profile three_zone, not 'local'"]


def test_audit_anchor_is_required(b):
    del doc(b, RM).data["audit_anchor"]
    assert "E-SCHEMA" in run_all(b).codes() and msgs(b, "E-REPORT-ANCHOR")
    s = json.loads(text("docs/schemas/report-manifest.schema.json"))
    assert "audit_anchor" in s["required"] and s["properties"]["audit_anchor"]["enum"] == ["countersigned", "local"]


def test_the_three_zone_anchor_still_needs_the_z3_countersignature(b):
    """D10 moves nothing for team / full: an anchor without a valid z3-executor countersignature is still an error."""
    log = doc(b, "audit-event.run-2026-09-23-001.example.jsonl").data
    anchor = next(e for e in log if e["event_type"] == "audit_anchor")
    anchor["payload"]["z3_countersignature"]["signer"] = "alice"
    assert "E-AUDIT-ANCHOR-SIG" in run_all(b).codes()


def test_a_single_host_anchor_keeps_the_same_format(lite):
    """The local anchor is the same event with the same countersignature format; only who runs the signer differs."""
    single_host(lite)
    assert "E-AUDIT-ANCHOR-SIG" not in run_all(lite).codes()
    log = next(d for d in lite.docs if d.kind == "audit-event").data
    next(e for e in log if e["event_type"] == "audit_anchor")["payload"]["z3_countersignature"] = None
    # a null countersignature is a wrong JSON type: run_all quarantines the log (E-INPUT-SHAPE) and the schema names
    # the field; the anchor check itself still rejects it when it is given the log
    assert {"E-INPUT-SHAPE", "E-SCHEMA"} <= run_all(lite).codes()
    assert any(i.code == "E-AUDIT-ANCHOR-SIG" for i in unquarantined(lite, g_audit))


# ================================================================ the specification
def test_08_specifies_the_profile_and_init():
    s = text("docs/08-implementation-spec.md")
    assert "### 11.20 Lite 的單機部署 profile 與 `vibecheck init`[H]" in s
    sec = s.split("### 11.20 Lite 的單機部署 profile", 1)[1].split("\n### ", 1)[0]     # section 11.21 follows it now
    rows = {ln.split("|")[1].strip() for ln in sec.splitlines() if ln.startswith("| ")}
    assert {"金鑰數量", "金鑰存放", "錨點副簽", "報告標示", "Z2 沙箱", "checkpointer", "套件存在性", "模型呼叫"} <= rows
    for needle in ("`deployment_profile: single_host`", "`E-ENG-DEPLOYMENT`", "`E-REPORT-ANCHOR`", "`audit_anchor: \"local\"`",
                   "**本機錨點**", "擋不住本人重寫整條鏈", "SqliteSaver", "不覆寫既有的 `DIR`", "**確定性最小切片**",
                   "沒有任何 LLM 呼叫", "只適用 `three_zone`"):
        assert needle in sec, needle
    steps = [ln for ln in sec.splitlines() if ln[:2] in ("1.", "2.", "3.", "4.", "5.", "6.")]
    assert len(steps) == 6
    init = next(ln for ln in s.splitlines() if ln.startswith("| `vibecheck init` |"))
    assert "§11.20" in init and "規格待訂" not in init and "不覆寫既有目錄" in init
    assert "獨立行程與使用者。例外：`deployment_profile: single_host` 的 Lite 用本機錨點" in s
    for u in ("U-05", "U-07"):
        row = next(ln for ln in s.splitlines() if ln.startswith(f"| {u} |"))
        assert "`single_host` 的 Lite 除外" in row, u
    home = next(ln for ln in s.splitlines() if ln.startswith("1. **首頁**"))
    assert "稽核鏈為本機錨點，不能作為對外證據" in home


def test_07_states_the_six_decisions_and_the_first_slice():
    s = text("docs/07-roadmap.md")
    sec = s.split("**Lite 的單機部署 profile**", 1)[1].split("**人工操作的契約**", 1)[0]
    rows = [ln.split("|")[1].strip() for ln in sec.splitlines() if ln.startswith("| ") and not ln.startswith("| 要決定的事")]
    assert rows == ["根金鑰與人員金鑰是否同一把", "KMS 的本機替代", "副簽行程的隔離", "macOS／Windows 的 Z2", "checkpointer", "套件 registry"]
    assert "**確定性最小切片（MVP-0a）**" in sec and "W0＋W1＋SARIF" in sec and "沒有任何 LLM 呼叫" in sec
    assert "`vibecheck doctor` 已實作" in sec and "keychain 沒有實作" in sec and "沒有實測過 [A]" in sec           # a specification, not a claim that it runs


def test_the_other_documents_point_at_the_specification():
    assert "單機 profile（`deployment_profile: single_host`" in text("docs/02-methodology.md")
    row = next(ln for ln in text("docs/09-backlog.md").splitlines() if ln.startswith("| BL-70 |"))
    assert "08 §11.20" in row and "規格已訂" in row and "`doctor` 已實作" in row and "keychain" in row and "未實測" in row and "| 待辦 |" not in row
    a03 = text("docs/03-system-architecture.md")
    assert "`deployment_profile`（選用" in a03 and "`audit_anchor`（`E-REPORT-ANCHOR`）" in a03
    table = text("docs/schemas/README.md")
    assert "| `E-ENG-DEPLOYMENT` | 2026-11-22 內部審查（BL-70、D10）" in table and "| `E-REPORT-ANCHOR` | 2026-11-22 內部審查（BL-70、D10）" in table


def test_anchor_network_contract():
    spec = text("docs/08-implementation-spec.md").split("### 11.19", 1)[1].split("### 11.20", 1)[0]
    assert "Z1→Z3 mTLS HTTP JSON API" in spec
    assert "副簽服務不得主動對外連線" in spec
    assert "錨點副簽服務全程離線" not in spec


def test_registry_approval_contract(lite_base):
    schema = json.loads(text("docs/schemas/engagement.schema.json"))
    assert "public_package_registry" in schema["properties"]
    # Validate the new property and its cross-field restriction independently
    # of the signed fixture's external schema references.
    validator = Draft202012Validator({
        "type": "object",
        "properties": {"public_package_registry": schema["properties"]["public_package_registry"]},
        "allOf": schema["allOf"],
    })
    three_zone = doc(lite_base, "engagement.yaml").data
    single_host = {**three_zone, "deployment_profile": "single_host"}
    endpoint = "https://registry.example.org"
    assert validator.is_valid(three_zone)
    assert validator.is_valid(dict(single_host, public_package_registry=None))
    assert validator.is_valid(dict(single_host, public_package_registry=endpoint))
    assert not validator.is_valid(dict(three_zone, public_package_registry=endpoint))
    assert not validator.is_valid(dict(three_zone, deployment_profile="three_zone", public_package_registry=endpoint))
    assert not validator.is_valid(dict(single_host, assurance_profile="team", public_package_registry=endpoint))
    assert not validator.is_valid(dict(single_host, public_package_registry="http://registry.example.org"))
    spec = text("docs/08-implementation-spec.md")
    assert "在發出查詢前驗證委任簽章" in spec


def test_mvp0a_gap_contract():
    roadmap = text("docs/07-roadmap.md")
    spec = text("docs/08-implementation-spec.md")
    assert "足以涵蓋三項植入問題的固定資料" in roadmap
    assert "`status.json` 記為 `COMPLETED_WITH_GAPS`" in spec
    assert "`status.json` 記為 `COMPLETED`" in spec


def test_mvp0_x7_deployment_evidence():
    row = next(line for line in text("docs/07-roadmap.md").splitlines() if line.startswith("| MVP0-X7 |"))
    evidence = row.split("|")[3]
    for term in ("§11.20", "KMS", "正式根金鑰", "PostgreSQL", "gVisor", "audit_anchor: countersigned",
                 "SQLite", "vibecheck doctor", "缺容器", "audit_anchor: local",
                 # MVP-0a has no container path, so the doctor exit code and degradation reason are full MVP-0 only.
                 "MVP-0a 依定義不使用容器", "完整 MVP-0 缺容器時"):
        assert term in evidence


def test_t14_package_metadata_contract():
    task = next(line for line in text("docs/08-implementation-spec.md").splitlines() if line.startswith("- T-14 "))
    for term in ("§11.20", "本機快照", "缺口", "公開套件登錄服務", "Z2 的 metadata 鏡像"):
        assert term in task


def test_mvp0_x1_accepts_tool_artifacts_without_clusters():
    row = next(line for line in text("docs/07-roadmap.md").splitlines() if line.startswith("| MVP0-X1 |"))
    failure = row.split("|")[4]
    slice_failure, separator, full_failure = failure.partition("**完整 MVP-0**")
    assert separator
    assert "**MVP-0a**" in slice_failure
    for term in ("工具結果", "SARIF", "COMPLETED_WITH_GAPS", "空 SARIF"):
        assert term in slice_failure
    assert "叢集" not in slice_failure
    assert "`package_existence` 只核對報告與 SARIF" in full_failure
    spec = text("docs/08-implementation-spec.md")
    assert "MVP-0a 發布 `inventory.json`、`tool-results.json`、`results.sarif` 與 `status.json`" in spec


def test_w1_uses_read_only_metadata_without_moving_pkgcheck_out_of_z2():
    methodology = text("docs/02-methodology.md")
    package_row = next(line for line in methodology.splitlines() if line.startswith("| 套件存在性 |"))
    flow_row = next(line for line in methodology.splitlines() if line.startswith("| W1 | repo、SBOM"))
    assert "§11.20" in package_row and "唯讀中繼資料" in package_row
    assert "§11.20" in flow_row and "套件中繼資料" in flow_row
    assert "MVP-0a 的工具結果依 08 §11.20 發布" in methodology
    spec = text("docs/08-implementation-spec.md")
    assert "主機僅取得中繼資料" in spec
    assert "由 Z2 的 `pkgcheck:exists` 產生檢查結果" in spec
    assert "資料不足一律記為未知" in spec
    registry = yaml.safe_load(text("docs/examples/tools.yaml"))
    pkgcheck = registry["tools"]["pkgcheck"]
    assert pkgcheck["zone"] == "Z2"
    assert "唯讀中繼資料" in pkgcheck["modes"]["exists"]["description"]


def test_architecture_distinguishes_anchor_transport_from_registry_egress():
    anchor = next(line for line in text("docs/03-system-architecture.md").splitlines()
                  if line.startswith("- **Z3 副簽**"))
    for term in ("完整 MVP-0", "內部 mTLS", "stdin／stdout", "不得向受測目標發送請求", "§11.20"):
        assert term in anchor
    assert "白箱、不連網" not in anchor


@pytest.mark.parametrize(
    ("path", "prefix"),
    [
        pytest.param("docs/00-overview.md", "| Lite |", id="overview"),
        pytest.param("docs/07-roadmap.md", "**Lite 白箱快速模式是 MVP-0 的預設入口**", id="roadmap"),
    ],
)
def test_lite_init_documents_three_keys(path, prefix):
    row = next((line for line in text(path).splitlines() if line.startswith(prefix)), "")
    init_sentence = row.partition("`vibecheck init`")[2].partition("。")[0]
    assert "三把金鑰" in init_sentence, f"{path}: {init_sentence}"


def test_mvp0_x2_distinguishes_egress_by_deployment():
    row = next((line for line in text("docs/07-roadmap.md").splitlines() if line.startswith("| MVP0-X2 |")), "")
    assert row
    _, _, criterion, evidence, failure, _ = row.split("|")
    assert "Lite 單機依 08 §11.20 的核准範圍出站" in criterion
    assert "MVP-0a 預設完全離線" in criterion
    assert "三區部署只經模型閘道（Model Gateway）與套件鏡像出站" in criterion
    assert "各模式均禁止向受測目標發送請求" in criterion
    assert "所有 LLM 呼叫均在遮罩之後" in criterion
    assert "涵蓋主機與沙箱" in evidence
    assert "違反該模式的出站規則或遮罩順序" in failure
