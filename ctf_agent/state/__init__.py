"""Deterministic, derived challenge world state.

This package is a *projection* of tool observations.  It never replaces the
authoritative blackboard, never carries plaintext credentials, and never
produces a flag candidate.  Flag extraction and official submission remain in
the platform layer.
"""

from .model import (
    AssetRecord,
    CoverageCell,
    CredentialRecord,
    EndpointRecord,
    FindingRecord,
    HypothesisRecord,
    WorldState,
)
from .extract import (
    ChallengeProfile,
    classify_challenge,
    extract_surface,
    extract_workbench_surface,
)

__all__ = [
    "AssetRecord",
    "CoverageCell",
    "CredentialRecord",
    "EndpointRecord",
    "FindingRecord",
    "HypothesisRecord",
    "WorldState",
    "ChallengeProfile",
    "extract_surface",
    "extract_workbench_surface",
    "classify_challenge",
]
