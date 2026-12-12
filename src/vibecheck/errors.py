# SPDX-License-Identifier: Apache-2.0
"""Canonical runtime error hierarchy and §6.1 error classification table (docs/08 §6.1; T-02; #149)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ErrorSpec:
    """One row of docs/08 section 6.1: error_class, retry policy, run consequence, audit events, and CLI exit code."""

    error_class: str
    retryable: bool
    max_retries: int
    run_consequence: str
    audit_events: tuple[str, ...]
    exit_code: int | None


ERROR_TABLE: dict[str, ErrorSpec] = {
    "ConfigInvalid": ErrorSpec("ConfigInvalid", False, 0, "FAILED", ("config_loaded",), 3),
    "SchemaInvalid": ErrorSpec("SchemaInvalid", False, 0, "FAILED", ("schema_repair", "artifact_validation"), 3),
    "StrictYAMLError": ErrorSpec("StrictYAMLError", False, 0, "FAILED", ("config_loaded", "signature_invalid"), 3),
    "StrictJSONError": ErrorSpec("StrictJSONError", False, 0, "FAILED", ("config_loaded", "artifact_validation", "signature_invalid"), 3),
    "SignatureInvalid": ErrorSpec("SignatureInvalid", False, 0, "ABORTED", ("signature_invalid", "engagement_verify_failed", "roe_verify_failed"), 4),
    "RegistryRollback": ErrorSpec("RegistryRollback", False, 0, "ABORTED", ("signature_invalid", "engagement_verify_failed", "roe_verify_failed"), 4),
    "PolicyDenied": ErrorSpec("PolicyDenied", False, 0, "SKIPPED", ("policy_decision",), 5),
    "LegalReviewPending": ErrorSpec("LegalReviewPending", False, 0, "SUSPENDED", ("roe_verify_failed",), 5),
    "OutsideWindow": ErrorSpec("OutsideWindow", False, 0, "SUSPENDED", ("run_status_changed",), 5),
    "RedactionMissing": ErrorSpec("RedactionMissing", False, 0, "FAILED", ("llm_refused_policy",), 5),
    "ModelNotAllowed": ErrorSpec("ModelNotAllowed", False, 0, "MISSING_VOTE", ("llm_refused_policy", "policy_violation"), 5),
    "DataClassDenied": ErrorSpec("DataClassDenied", False, 0, "MISSING_VOTE", ("llm_refused_policy", "policy_violation"), 5),
    "EndpointDenied": ErrorSpec("EndpointDenied", False, 0, "MISSING_VOTE", ("llm_refused_policy", "policy_violation"), 5),
    "BudgetExceeded": ErrorSpec("BudgetExceeded", False, 0, "WAITING_GATE", ("budget_exhausted",), None),
    "ProviderRateLimited": ErrorSpec("ProviderRateLimited", True, 3, "MISSING_VOTE", ("retry", "missing_vote"), None),
    "ProviderUnavailable": ErrorSpec("ProviderUnavailable", True, 3, "MISSING_VOTE", ("retry", "fallback_used", "missing_vote"), None),
    "ProviderRefused": ErrorSpec("ProviderRefused", False, 0, "MISSING_VOTE", ("missing_vote",), None),
    "SchemaRepairExhausted": ErrorSpec("SchemaRepairExhausted", False, 0, "MISSING_VOTE", ("schema_repair", "missing_vote"), None),
    "SandboxInfraError": ErrorSpec("SandboxInfraError", True, 1, "GAP_OR_FAILED", ("sandbox_job_end",), 9),
    "SandboxLimitExceeded": ErrorSpec("SandboxLimitExceeded", False, 0, "GAP", ("sandbox_job_end",), None),
    "EgressBlocked": ErrorSpec("EgressBlocked", False, 0, "DISCARD_RESULT", ("egress_blocked",), None),
    "ScopeViolation": ErrorSpec("ScopeViolation", False, 0, "STOP_JOB", ("egress_blocked", "policy_violation"), 5),
    "OwnershipFailed": ErrorSpec("OwnershipFailed", False, 0, "SKIPPED_OR_STOPPED", ("ownership_check",), None),
    "Z3Unavailable": ErrorSpec("Z3Unavailable", True, 3, "SUSPENDED", ("run_status_changed",), 9),
    "AnchorRejected": ErrorSpec("AnchorRejected", False, 0, "SUSPENDED", ("anchor_rejected",), 9),
    "StaleLease": ErrorSpec("StaleLease", False, 0, "STOP_WORKER", ("policy_violation",), None),
    "JobAlreadyExecuted": ErrorSpec("JobAlreadyExecuted", False, 0, "RETURN_CACHED", ("job_skipped",), None),
    "ReferenceExpired": ErrorSpec("ReferenceExpired", False, 0, "FAILED", ("policy_violation",), 8),
    "NotFound": ErrorSpec("NotFound", False, 0, "FAILED", ("artifact_validation",), 8),
    "StopConditionTriggered": ErrorSpec("StopConditionTriggered", False, 0, "STOPPED", ("stop_condition",), None),
    "BuildMismatch": ErrorSpec("BuildMismatch", False, 0, "SKIPPED", ("policy_decision",), None),
    "SessionUnavailable": ErrorSpec("SessionUnavailable", True, 1, "SKIPPED", ("session_login",), None),
    "SeedSetupFailed": ErrorSpec("SeedSetupFailed", False, 0, "SKIPPED", ("tool_invocation_end",), None),
    "TeardownFailed": ErrorSpec("TeardownFailed", True, 1, "COMPLETED_WITH_GAPS", ("tool_invocation_end",), None),
    "RestoreFailed": ErrorSpec("RestoreFailed", True, 2, "FAILED", ("restore_failed",), None),
    "IntegrityError": ErrorSpec("IntegrityError", False, 0, "FAILED", ("policy_violation",), 8),
    "AuditUnavailable": ErrorSpec("AuditUnavailable", True, 3, "FAILED", (), 9),
    "StoreUnavailable": ErrorSpec("StoreUnavailable", True, 5, "PROCESS_EXIT", (), 9),
    "InternalError": ErrorSpec("InternalError", False, 0, "FAILED", ("run_status_changed",), 1),
}

NEVER_RETRY: frozenset[str] = frozenset({
    "SignatureInvalid",
    "RegistryRollback",
    "PolicyDenied",
    "ScopeViolation",
    "StopConditionTriggered",
    "BudgetExceeded",
    "IntegrityError",
    "AnchorRejected",
})


class VibeCheckError(Exception):
    """Base runtime exception carrying its §6.1 error_class and exit_code."""

    error_class: str = "InternalError"

    def __init__(self, message: str, *, signed: bool = False) -> None:
        super().__init__(message)
        self._signed = signed

    @property
    def spec(self) -> ErrorSpec:
        return ERROR_TABLE[self.error_class]

    @property
    def exit_code(self) -> int | None:
        if self._signed and self.error_class in ("StrictYAMLError", "StrictJSONError"):
            return 4
        return self.spec.exit_code

    @property
    def retryable(self) -> bool:
        return self.spec.retryable


class ConfigInvalid(VibeCheckError):
    error_class = "ConfigInvalid"


class SchemaInvalid(VibeCheckError):
    error_class = "SchemaInvalid"


class StrictYAMLConfigError(VibeCheckError):
    error_class = "StrictYAMLError"


class StrictJSONConfigError(VibeCheckError):
    error_class = "StrictJSONError"


class SignatureInvalid(VibeCheckError):
    error_class = "SignatureInvalid"


class RegistryRollback(VibeCheckError):
    error_class = "RegistryRollback"


class PolicyDenied(VibeCheckError):
    error_class = "PolicyDenied"


class LegalReviewPending(VibeCheckError):
    error_class = "LegalReviewPending"


class OutsideWindow(VibeCheckError):
    error_class = "OutsideWindow"


class RedactionMissing(VibeCheckError):
    error_class = "RedactionMissing"


class ModelNotAllowed(VibeCheckError):
    error_class = "ModelNotAllowed"


class DataClassDenied(VibeCheckError):
    error_class = "DataClassDenied"


class EndpointDenied(VibeCheckError):
    error_class = "EndpointDenied"


class BudgetExceeded(VibeCheckError):
    error_class = "BudgetExceeded"


class ProviderRateLimited(VibeCheckError):
    error_class = "ProviderRateLimited"


class ProviderUnavailable(VibeCheckError):
    error_class = "ProviderUnavailable"


class ProviderRefused(VibeCheckError):
    error_class = "ProviderRefused"


class SchemaRepairExhausted(VibeCheckError):
    error_class = "SchemaRepairExhausted"


class SandboxInfraError(VibeCheckError):
    error_class = "SandboxInfraError"


class SandboxLimitExceeded(VibeCheckError):
    error_class = "SandboxLimitExceeded"


class EgressBlocked(VibeCheckError):
    error_class = "EgressBlocked"


class ScopeViolation(VibeCheckError):
    error_class = "ScopeViolation"


class OwnershipFailed(VibeCheckError):
    error_class = "OwnershipFailed"


class StaleLease(VibeCheckError):
    error_class = "StaleLease"


class JobAlreadyExecuted(VibeCheckError):
    error_class = "JobAlreadyExecuted"


class StopConditionTriggered(VibeCheckError):
    error_class = "StopConditionTriggered"


class BuildMismatch(VibeCheckError):
    error_class = "BuildMismatch"


class SessionUnavailable(VibeCheckError):
    error_class = "SessionUnavailable"


class SeedSetupFailed(VibeCheckError):
    error_class = "SeedSetupFailed"


class TeardownFailed(VibeCheckError):
    error_class = "TeardownFailed"


class RestoreFailed(VibeCheckError):
    error_class = "RestoreFailed"


class CasError(VibeCheckError):
    """Base error for ContentStore operations."""

    error_class = "StoreUnavailable"


class NotFound(CasError):
    """Object does not exist in this engagement's CAS (or its KEK was destroyed)."""

    error_class = "NotFound"


class ReferenceExpired(CasError):
    """Hash is not authorization: `run_id` has no active (non-revoked, non-expired) lifecycle reference."""

    error_class = "ReferenceExpired"


class IntegrityError(CasError):
    """Ciphertext authentication failed or recomputed plaintext SHA-256 does not match the ref."""

    error_class = "IntegrityError"


class Z3Unavailable(VibeCheckError):
    """The countersigner could not be reached or its state could not be read or written; the request may be retried."""

    error_class = "Z3Unavailable"


class StoreUnavailable(VibeCheckError):
    error_class = "StoreUnavailable"


class InternalError(VibeCheckError):
    error_class = "InternalError"


def lookup_error(exc_or_name: BaseException | str) -> ErrorSpec:
    """Resolve an exception instance or error_class name to its canonical §6.1 ErrorSpec."""
    if isinstance(exc_or_name, str):
        return ERROR_TABLE.get(exc_or_name, ERROR_TABLE["InternalError"])
    if isinstance(exc_or_name, VibeCheckError):
        return exc_or_name.spec
    name = type(exc_or_name).__name__
    if name == "RecordInvalid":
        return ERROR_TABLE["SchemaInvalid"]
    return ERROR_TABLE.get(name, ERROR_TABLE["InternalError"])
