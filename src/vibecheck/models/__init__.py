# SPDX-License-Identifier: Apache-2.0
"""Runtime data models generated from docs/schemas (docs/08 section 3). Hand-written code lives here, never in _generated/.

The generator names each root model after its schema title, and the titles are Chinese (`RunRunRunstate` for run.schema.json);
these exports give every schema with a root type a readable name, and SCHEMA_MODELS maps the schema file name to it.
common.schema.json only holds $defs and has no root model.
"""

from __future__ import annotations

from pydantic import BaseModel

from ._generated import (
    agent_registry_schema,
    audit_event_schema,
    calibration_schema,
    checkpoint_metadata_schema,
    cluster_schema,
    commander_plan_schema,
    crosswalk_schema,
    decisions_schema,
    dfd_schema,
    engagement_schema,
    feedback_schema,
    finding_schema,
    gate_record_schema,
    invariants_schema,
    inventory_schema,
    key_registry_schema,
    licenses_schema,
    model_registry_schema,
    redaction_map_schema,
    report_manifest_schema,
    report_withdrawal_schema,
    requirement_schema,
    roe_schema,
    run_schema,
    seed_manifest_schema,
    seed_threats_schema,
    selftest_report_schema,
    slice_schema,
    testcase_schema,
    testresult_schema,
    threat_schema,
    tool_registry_schema,
    toolkit_config_schema,
    verdict_schema,
    w4_testcase_schema,
)

AgentRegistry = agent_registry_schema.AgentRegistryAgentsYaml
AuditEvent = audit_event_schema.AuditeventJsonl
Calibration = calibration_schema.CalibrationD15
CheckpointMetadata = checkpoint_metadata_schema.CheckpointMetadataCheckpoint
Cluster = cluster_schema.Cluster
CommanderPlan = commander_plan_schema.Commanderplan
Crosswalk = crosswalk_schema.Crosswalk
Decisions = decisions_schema.GateDecisionsVibecheckGateApproveDecisionsDecisionsYaml
Dfd = dfd_schema.Dfd
Engagement = engagement_schema.EngagementG0A
Feedback = feedback_schema.Feedback
Finding = finding_schema.Finding
GateRecord = gate_record_schema.Gaterecord
Invariants = invariants_schema.InvariantsInvariantsYamlG1
Inventory = inventory_schema.InventoryW0
KeyRegistry = key_registry_schema.KeyRegistryKeyRegistryYaml
Licenses = licenses_schema.LicensesLicensesYaml
ModelRegistry = model_registry_schema.ModelRegistryModelsYaml
RedactionMap = redaction_map_schema.RedactionMapSecrets
ReportManifest = report_manifest_schema.ReportManifest
ReportWithdrawal = report_withdrawal_schema.Reportwithdrawal
Requirement = requirement_schema.Requirement
Roe = roe_schema.Roe
Run = run_schema.RunRunRunstate
SeedManifest = seed_manifest_schema.SeedManifest
SeedThreats = seed_threats_schema.SeedThreats
SelftestReport = selftest_report_schema.SelftestReportSelftestReportJson
Slice = slice_schema.Slice
Testcase = testcase_schema.Testcase
Testresult = testresult_schema.Testresult
Threat = threat_schema.Threat
ToolRegistry = tool_registry_schema.ToolRegistryToolsYaml
ToolkitConfig = toolkit_config_schema.ToolkitConfigToolkitYaml
Verdict = verdict_schema.Verdict
W4Testcase = w4_testcase_schema.W4Testcase

SCHEMA_MODELS: dict[str, type[BaseModel]] = {
    "agent-registry": AgentRegistry,
    "audit-event": AuditEvent,
    "calibration": Calibration,
    "checkpoint-metadata": CheckpointMetadata,
    "cluster": Cluster,
    "commander-plan": CommanderPlan,
    "crosswalk": Crosswalk,
    "decisions": Decisions,
    "dfd": Dfd,
    "engagement": Engagement,
    "feedback": Feedback,
    "finding": Finding,
    "gate-record": GateRecord,
    "invariants": Invariants,
    "inventory": Inventory,
    "key-registry": KeyRegistry,
    "licenses": Licenses,
    "model-registry": ModelRegistry,
    "redaction-map": RedactionMap,
    "report-manifest": ReportManifest,
    "report-withdrawal": ReportWithdrawal,
    "requirement": Requirement,
    "roe": Roe,
    "run": Run,
    "seed-manifest": SeedManifest,
    "seed-threats": SeedThreats,
    "selftest-report": SelftestReport,
    "slice": Slice,
    "testcase": Testcase,
    "testresult": Testresult,
    "threat": Threat,
    "tool-registry": ToolRegistry,
    "toolkit-config": ToolkitConfig,
    "verdict": Verdict,
    "w4-testcase": W4Testcase,
}

__all__ = ["AgentRegistry", "AuditEvent", "Calibration", "CheckpointMetadata", "Cluster", "CommanderPlan", "Crosswalk", "Decisions", "Dfd", "Engagement", "Feedback", "Finding", "GateRecord", "Invariants", "Inventory", "KeyRegistry", "Licenses", "ModelRegistry", "RedactionMap", "ReportManifest", "ReportWithdrawal", "Requirement", "Roe", "Run", "SeedManifest", "SeedThreats", "SelftestReport", "Slice", "Testcase", "Testresult", "Threat", "ToolRegistry", "ToolkitConfig", "Verdict", "W4Testcase", "SCHEMA_MODELS", "RecordInvalid", "validate_record"]

from .records import RecordInvalid, validate_record  # noqa: E402  (records reads SCHEMA_MODELS)
