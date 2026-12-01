from .slim_runner import (
    RunOutcome,
    ScopedArtifactReader,
    ScopedArtifactSink,
    SlimRunner,
    SlimRunnerDeps,
)
from .state import is_complete, new_flags_this_run

Runner = SlimRunner
RunnerDeps = SlimRunnerDeps

__all__ = [
    "RunOutcome",
    "Runner",
    "RunnerDeps",
    "ScopedArtifactReader",
    "ScopedArtifactSink",
    "SlimRunner",
    "SlimRunnerDeps",
    "is_complete",
    "new_flags_this_run",
]
