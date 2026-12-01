"""Error taxonomy and CLI exit-code mapping."""
from __future__ import annotations


class CtfAgentError(Exception):
    """Base error for the agent."""

    code = "internal_error"
    exit_code = 4

    def __init__(self, message: str, *, code: str | None = None, details: dict | None = None):
        super().__init__(message)
        if code:
            self.code = code
        self.details = details or {}


class ConfigError(CtfAgentError):
    code = "config_error"
    exit_code = 3


class PolicyDenied(CtfAgentError):
    code = "policy_denied"
    exit_code = 2


class BudgetExhausted(CtfAgentError):
    code = "budget_exhausted"
    exit_code = 2


class MemoryTrialExhausted(CtfAgentError):
    """An explicitly attributed old method has no remaining trial budget."""

    code = "memory_trial_exhausted"
    exit_code = 2


class RunPaused(CtfAgentError):
    code = "run_paused"
    exit_code = 2


class RunStopped(CtfAgentError):
    code = "run_stopped"
    exit_code = 2


class ToolExecutionError(CtfAgentError):
    code = "tool_error"
    exit_code = 4


class ModelError(CtfAgentError):
    code = "model_error"
    exit_code = 4


class ModelDeadlineExhausted(ModelError):
    """A model chain cannot continue within the caller's time budget."""

    code = "model_deadline_exhausted"


class ModelFormatError(ModelError):
    code = "model_format_error"
    exit_code = 2


class ModelIncompatible(ModelError):
    code = "model_incompatible"
    exit_code = 2


class PlatformError(CtfAgentError):
    code = "platform_error"
    exit_code = 4


class SandboxUnavailable(ToolExecutionError):
    code = "sandbox_unavailable"


class ArtifactIntegrityError(CtfAgentError):
    code = "artifact_integrity_error"
    exit_code = 4


class ArtifactAccessError(CtfAgentError):
    code = "artifact_access_error"
    exit_code = 2


def exit_code_for(error: BaseException) -> int:
    if isinstance(error, CtfAgentError):
        return error.exit_code
    return 4
