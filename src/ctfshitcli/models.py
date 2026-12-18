"""Shared domain and application service result models for ctfshitcli.

Contains relocated pure result contracts (`FlagSubmissionResult`,
`HistoryLoadResult`) and typed application service result dataclasses.
Zero Click, Rich, UI, or network-client dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from ctfshitcli.submission_outcomes import NormalizedSubmissionOutcome, SubmissionOutcome

if TYPE_CHECKING:
    from ctfshitcli.offline_cache import CacheMetadata

__all__ = [
    "ActivitySummary",
    "BulkPullResult",
    "BulkSubmissionWorkflowResult",
    "BundleFileEntry",
    "CachedCategoryCount",
    "CategoryStatsRow",
    "CategorySummaryResult",
    "CategorySummaryRow",
    "ChallengeIdentityResolution",
    "ChallengePullFailure",
    "ConfigUpdateResult",
    "DiagnosticCheck",
    "DiagnosticSeverity",
    "DoctorReport",
    "FlagSubmissionResult",
    "HistoryLoadResult",
    "LocalCategoryCount",
    "LocalProfileEntry",
    "ManualSubmissionResult",
    "OfflineChallengeListResult",
    "OnlineChallengeListResult",
    "PortabilityLimits",
    "ProfileInspection",
    "ProfileLimits",
    "ProfileListResult",
    "ProfileOperationResult",
    "SinglePullResult",
    "SubmissionHistoryLookupResult",
    "SyncOfflineResult",
    "WorkspaceExportResult",
    "WorkspaceImportResult",
    "WorkspaceStatsReport",
    "WorkspaceStatusLimits",
    "WorkspaceStatusReport",
]


class FlagSubmissionResult:
    """Represents the normalized result of a flag submission."""

    def __init__(
        self,
        challenge_id: int,
        challenge_name: str,
        flag: str,
        success: bool,
        correct: Optional[bool] = None,
        message: str = "",
        error: Optional[str] = None,
        status: str = "",
        *,
        outcome: Optional[SubmissionOutcome] = None,
        raw_status: Optional[str] = None,
        remote_response_received: bool = False,
        definite_rejection: bool = False,
        indeterminate: bool = False,
        local_history_persisted: Optional[bool] = None,
        local_metadata_persisted: Optional[bool] = None,
        local_persistence_errors: Optional[List[str]] = None,
    ):
        """
        Initialize submission result.

        Args:
            challenge_id:             Challenge ID.
            challenge_name:           Challenge name.
            flag:                     Flag that was submitted.
            success:                  Whether the HTTP request succeeded.
            correct:                  Whether the flag was confirmed correct (None if unknown).
            message:                  Human-readable message from CTFd.
            error:                    Error string if submission raised or was invalid.
            status:                   Canonical or raw status string.
            outcome:                  Normalized SubmissionOutcome enum value.
            raw_status:               Raw status string from server if any.
            remote_response_received: Whether a valid HTTP/API response was received.
            definite_rejection:       Whether the attempt was definitely rejected.
            indeterminate:            Whether remote state is unknown/ambiguous.
        """
        if outcome is None:
            norm = (status or "").strip().lower()
            if norm == "correct" and correct is True:
                resolved_outcome = SubmissionOutcome.CORRECT
            elif norm == "already_solved":
                resolved_outcome = SubmissionOutcome.ALREADY_SOLVED
            elif norm == "incorrect":
                resolved_outcome = SubmissionOutcome.INCORRECT
            elif norm == "paused":
                resolved_outcome = SubmissionOutcome.PAUSED
            elif norm in ("ratelimited", "rate_limited"):
                resolved_outcome = SubmissionOutcome.RATELIMITED
            elif norm == "unknown":
                resolved_outcome = SubmissionOutcome.UNKNOWN
            elif error or norm == "error":
                resolved_outcome = SubmissionOutcome.ERROR
            elif correct is True and success:
                resolved_outcome = SubmissionOutcome.CORRECT
            elif correct is False and success:
                resolved_outcome = SubmissionOutcome.INCORRECT
            else:
                resolved_outcome = SubmissionOutcome.UNKNOWN
        else:
            resolved_outcome = outcome

        if correct is None and resolved_outcome != SubmissionOutcome.UNKNOWN:
            resolved_correct: Optional[bool] = resolved_outcome == SubmissionOutcome.CORRECT
        else:
            resolved_correct = correct

        self.challenge_id = challenge_id
        self.challenge_name = challenge_name
        self.flag = flag
        self.success = success
        self.correct = resolved_correct
        self.message = message
        self.error = error
        self.outcome = resolved_outcome
        self.raw_status = raw_status if raw_status is not None else (status or None)
        self.status = resolved_outcome.value
        self.remote_response_received = remote_response_received
        self.definite_rejection = definite_rejection
        self.indeterminate = indeterminate
        self.local_history_persisted = local_history_persisted
        self.local_metadata_persisted = local_metadata_persisted
        self.local_persistence_errors = list(local_persistence_errors or [])

    @property
    def accepted(self) -> bool:
        return self.outcome == SubmissionOutcome.CORRECT

    @property
    def already_solved(self) -> bool:
        return self.outcome == SubmissionOutcome.ALREADY_SOLVED

    @property
    def terminal(self) -> bool:
        return self.outcome in (SubmissionOutcome.CORRECT, SubmissionOutcome.ALREADY_SOLVED)

    @classmethod
    def from_normalized(
        cls,
        *,
        challenge_id: int,
        challenge_name: str,
        flag: str,
        normalized: NormalizedSubmissionOutcome,
    ) -> "FlagSubmissionResult":
        correct_flag: Optional[bool]
        if normalized.outcome == SubmissionOutcome.CORRECT:
            correct_flag = True
        elif normalized.outcome == SubmissionOutcome.UNKNOWN:
            correct_flag = None
        else:
            correct_flag = False

        return cls(
            challenge_id=challenge_id,
            challenge_name=challenge_name,
            flag=flag,
            success=(
                normalized.remote_response_received
                and not normalized.indeterminate
                and normalized.outcome != SubmissionOutcome.ERROR
            ),
            correct=correct_flag,
            message=normalized.message,
            error=normalized.error,
            status=normalized.outcome.value,
            outcome=normalized.outcome,
            raw_status=normalized.raw_status,
            remote_response_received=normalized.remote_response_received,
            definite_rejection=normalized.definite_rejection,
            indeterminate=normalized.indeterminate,
        )

    def __repr__(self) -> str:
        return f"<FlagResult #{self.challenge_id}: {self.outcome.value}>"


@dataclass(frozen=True)
class HistoryLoadResult:
    """Explicit load outcome distinguishing missing, valid, and unreadable/oversized history."""

    attempts: List[Dict[str, Any]] = field(repr=False)
    status: str  # "ok" | "missing" | "error"
    error: Optional[str]
    path: Path


@dataclass(frozen=True)
class SyncOfflineResult:
    """Result of synchronizing CTFd challenges and optional team solves into OfflineCache."""

    cached_count: int
    event_origin: str
    event_name: str
    team_solves_available: bool
    team_solve_count: Optional[int] = None
    warnings: Tuple[str, ...] = ()


@dataclass(frozen=True)
class OfflineChallengeListResult:
    """Result of listing challenges from the local read-only offline cache."""

    status: str  # "ok" | "missing" | "empty_snapshot" | "empty_filtered" | "error"
    challenges: Tuple[Dict[str, Any], ...] = ()
    cache_meta: Optional[CacheMetadata] = None
    category: Optional[str] = None
    search: Optional[str] = None
    solved_filter: Optional[str] = None  # None | "solved" | "unsolved"
    dataset_total_count: Optional[int] = None
    solved_count: int = 0
    earned_points: int = 0
    total_points: int = 0
    cache_status: str = "ok"
    cache_notes: Tuple[str, ...] = ()
    warnings: Tuple[str, ...] = ()
    error: Optional[str] = None


@dataclass(frozen=True)
class OnlineChallengeListResult:
    """Result of listing challenges from CTFd API with optional category filtering."""

    challenges: Tuple[Dict[str, Any], ...]
    category: Optional[str] = None
    solved_count: int = 0
    earned_points: int = 0
    total_points: int = 0


@dataclass(frozen=True)
class CategorySummaryRow:
    """Aggregated solve statistics for a single challenge category."""

    category: str
    total: int
    solved: int
    remaining: int
    points: int


@dataclass(frozen=True)
class CategorySummaryResult:
    """Sorted category summary across visible CTFd challenges."""

    rows: Tuple[CategorySummaryRow, ...]
    total_challenges: int


@dataclass(frozen=True)
class ChallengePullFailure:
    """Failure details for an individual challenge during bulk pull."""

    challenge_id: Any
    challenge_name: str
    error: str


@dataclass(frozen=True)
class SinglePullResult:
    """Result of downloading attachments for a single challenge."""

    challenge_id: int
    dest_dir: Path
    downloaded_files: Tuple[Path, ...]
    failed_files: Tuple[str, ...]
    no_files_message: Optional[str] = None
    auto_detected_name: Optional[str] = None


@dataclass(frozen=True)
class BulkPullResult:
    """Result of scaffolding and downloading attachments across all challenges."""

    total_challenges: int
    scaffolded_count: int
    challenges_with_files: int
    failures: Tuple[ChallengePullFailure, ...] = ()
    warnings: Tuple[str, ...] = ()
    budget_exhausted: bool = False
    budget_exhaustion_reason: Optional[str] = None

    @property
    def succeeded(self) -> bool:
        return len(self.failures) == 0


@dataclass(frozen=True)
class ChallengeIdentityResolution:
    """Resolved target challenge ID and local directory match status for manual submission."""

    challenge_id: int
    auto_detected: bool
    detected_name: Optional[str]
    local_dir_matches: bool
    cwd_challenge_id: Optional[int]
    mismatch_warning: Optional[str] = None
    event_binding: Tuple[bool, object] = (False, None)


@dataclass(frozen=True)
class ManualSubmissionResult:
    """Result of a manual flag submission workflow separating remote and local outcomes."""

    challenge_id: int
    submission: FlagSubmissionResult
    auto_formatted: bool = False
    formatted_flag: str = field(default="", repr=False)
    local_dir_matches: bool = False
    mismatch_warning: Optional[str] = None
    local_history_persisted: Optional[bool] = None
    local_metadata_persisted: Optional[bool] = None
    local_warnings: Tuple[str, ...] = ()
    exit_code: int = 0


@dataclass(frozen=True)
class BulkSubmissionWorkflowResult:
    """Result of a bulk CSV flag submission workflow."""

    results: Tuple[FlagSubmissionResult, ...]
    summary: Dict[str, int]
    exit_code: int


@dataclass(frozen=True)
class SubmissionHistoryLookupResult:
    """Result of looking up local submission attempts for a challenge."""

    challenge_id: int
    status: str  # "ok" | "missing" | "error"
    attempts: Tuple[Dict[str, Any], ...] = field(default=(), repr=False)
    source_dir: Optional[Path] = None
    error: Optional[str] = None


@dataclass(frozen=True)
class ConfigUpdateResult:
    """Result of updating a workspace configuration setting."""

    canonical_key: str
    written_value: Any = field(repr=False)
    safe_display_value: str = ""
    is_sensitive: bool = False
    cache_identity_mismatch: bool = False
    warnings: Tuple[str, ...] = ()


class DiagnosticSeverity(str, Enum):
    """Severity levels for local diagnostic checks."""

    PASS = "PASS"
    WARNING = "WARNING"
    FAIL = "FAIL"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass(frozen=True)
class DiagnosticCheck:
    """Single read-only local diagnostic check result."""

    id: str
    title: str
    severity: DiagnosticSeverity
    summary: str
    remediation: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DoctorReport:
    """Aggregated local diagnostic report for `ctf doctor`."""

    overall_status: str  # "ok" | "warning" | "error"
    exit_code: int
    app_version: str
    python_version: str
    cwd: Path
    workspace_root: Optional[Path]
    checks: Tuple[DiagnosticCheck, ...]
    counts: Dict[str, int]
    warnings: Tuple[str, ...] = ()
    errors: Tuple[str, ...] = ()


@dataclass(frozen=True)
class WorkspaceStatusLimits:
    """Finite resource boundaries enforced during local workspace status inspection."""

    max_visited_entries: int = 5_000
    max_traversal_depth: int = 16
    max_discovered_metadata_files: int = 1_000
    max_meta_bytes: int = 1 * 1024 * 1024

    def __post_init__(self) -> None:
        for name in (
            "max_visited_entries",
            "max_traversal_depth",
            "max_discovered_metadata_files",
            "max_meta_bytes",
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")


@dataclass(frozen=True)
class LocalCategoryCount:
    """Local workspace challenge count summary for a single category."""

    category: str
    total: int
    solved: int


@dataclass(frozen=True)
class CachedCategoryCount:
    """Offline cache challenge summary for a single category."""

    category: str
    total: int
    solved: int
    points: int


@dataclass(frozen=True)
class WorkspaceStatusReport:
    """Aggregated read-only local workspace and offline cache status (`ctf status`)."""

    status: str  # "ok" | "warning" | "partial" | "error"
    exit_code: int
    workspace_found: bool
    workspace_root: Optional[Path]
    cwd: Path
    current_challenge_relpath: Optional[str] = None
    current_challenge_id: Optional[int] = None
    current_challenge_name: Optional[str] = None
    config_available: bool = False
    config_valid: Optional[bool] = None
    config_source: str = "missing"  # "workspace" | "env" | "missing" | "invalid"
    event_name: Optional[str] = None
    event_origin: Optional[str] = None
    local_challenges_available: bool = False
    local_challenges_total: Optional[int] = None
    local_challenges_solved: Optional[int] = None
    local_challenges_unsolved: Optional[int] = None
    local_metadata_errors: int = 0
    local_scan_truncated: bool = False
    local_categories: Tuple[LocalCategoryCount, ...] = ()
    cache_status: str = "missing"
    cache_available: bool = False
    cache_challenges_total: Optional[int] = None
    cache_challenges_solved: Optional[int] = None
    cache_earned_points: Optional[int] = None
    cache_total_points: Optional[int] = None
    cache_last_sync_at: Optional[str] = None
    cache_is_stale: Optional[bool] = None
    cache_is_legacy: Optional[bool] = None
    cache_event_origin: Optional[str] = None
    cache_event_name: Optional[str] = None
    cache_team_state: Optional[str] = None
    cache_categories: Tuple[CachedCategoryCount, ...] = ()
    warnings: Tuple[str, ...] = ()
    errors: Tuple[str, ...] = ()
    cache_errors: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ProfileLimits:
    """Finite resource boundaries for the local workspace profile registry."""

    max_profiles: int = 100
    max_file_bytes: int = 256 * 1024
    max_name_len: int = 64
    max_description_bytes: int = 200
    max_path_bytes: int = 4096

    def __post_init__(self) -> None:
        for name in (
            "max_profiles",
            "max_file_bytes",
            "max_name_len",
            "max_description_bytes",
            "max_path_bytes",
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")


@dataclass(frozen=True)
class LocalProfileEntry:
    """Non-secret local workspace profile reference."""

    name: str
    workspace_path: Path
    description: str = ""
    default_flat: bool = False
    created_at: str = ""
    updated_at: str = ""


@dataclass(frozen=True)
class ProfileInspection:
    """Read-only inspection of a local profile and its referenced workspace."""

    entry: LocalProfileEntry
    is_active: bool
    workspace_exists: bool
    workspace_valid: bool
    cache_exists: bool
    event_name: Optional[str] = None
    event_origin: Optional[str] = None
    issues: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ProfileListResult:
    """Result of listing registered local workspace profiles."""

    registry_path: Path
    active_profile: Optional[str]
    profiles: Tuple[ProfileInspection, ...] = ()
    warnings: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ProfileOperationResult:
    """Result of creating, selecting, or removing a local workspace profile entry."""

    action: str  # "added" | "updated" | "activated" | "removed"
    profile_name: str
    workspace_path: Path
    active_profile: Optional[str]
    warnings: Tuple[str, ...] = ()


@dataclass(frozen=True)
class CategoryStatsRow:
    """Per-category completion and point summary for local workspace statistics."""

    category: str
    total: Optional[int]
    completed: Optional[int]
    remaining: Optional[int]
    completion_pct: Optional[float]
    earned_points: Optional[int] = None
    total_points: Optional[int] = None
    local_dirs_total: int = 0
    local_dirs_solved: int = 0
    source: str = "unavailable"


@dataclass(frozen=True)
class ActivitySummary:
    """Read-only summary of local submission history timestamps and counts."""

    available: bool
    total_attempts: int = 0
    accepted_attempts: int = 0
    last_activity_at: Optional[str] = None
    earliest_activity_at: Optional[str] = None
    challenges_with_history: int = 0
    missing_timestamp_count: int = 0


@dataclass(frozen=True)
class WorkspaceStatsReport:
    """Read-only local workspace and team statistics report (`T7.5`)."""

    generated_at: str
    workspace_root: Optional[Path]
    workspace_available: bool
    event_name: Optional[str]
    event_origin: Optional[str]
    data_source: str  # "cache" | "local" | "cache_and_local" | "unavailable"
    cache_status: str
    cache_available: bool
    cache_is_stale: Optional[bool]
    cache_is_legacy: Optional[bool]
    cache_last_sync_at: Optional[str]
    team_state: Optional[str]
    individual_attribution_available: bool
    total_challenges: Optional[int]
    completed_challenges: Optional[int]
    remaining_challenges: Optional[int]
    completion_pct: Optional[float]
    earned_points: Optional[int]
    total_points: Optional[int]
    points_pct: Optional[float]
    points_incomplete: bool
    local_challenges_total: Optional[int]
    local_challenges_solved: Optional[int]
    workspace_coverage_pct: Optional[float]
    duplicate_records_count: int = 0
    missing_category_count: int = 0
    partial_records_count: int = 0
    categories: Tuple[CategoryStatsRow, ...] = ()
    activity: ActivitySummary = ActivitySummary(available=False)
    limitations: Tuple[str, ...] = ()
    warnings: Tuple[str, ...] = ()
    errors: Tuple[str, ...] = ()


@dataclass(frozen=True)
class PortabilityLimits:
    """Finite resource boundaries for workspace export/import bundles (`T7.6`)."""

    max_files: int = 500
    max_file_bytes: int = 2 * 1024 * 1024
    max_total_bytes: int = 20 * 1024 * 1024
    max_archive_bytes: int = 25 * 1024 * 1024
    max_path_len: int = 240
    max_manifest_bytes: int = 1 * 1024 * 1024
    max_tar_entries: int = 2000

    def __post_init__(self) -> None:
        for name in (
            "max_files",
            "max_file_bytes",
            "max_total_bytes",
            "max_archive_bytes",
            "max_path_len",
            "max_manifest_bytes",
            "max_tar_entries",
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")


@dataclass(frozen=True)
class BundleFileEntry:
    """Manifest entry for a single allowlisted file in a workspace bundle."""

    arcname: str
    size_bytes: int
    sha256: str
    kind: str  # "config" | "challenge_meta" | "documentation"


@dataclass(frozen=True)
class WorkspaceExportResult:
    """Result of exporting a local workspace using positive inclusion."""

    bundle_path: Path
    workspace_root: Path
    format_version: str
    dry_run: bool
    files_included: Tuple[BundleFileEntry, ...] = ()
    total_bytes: int = 0
    skipped_entries: int = 0
    warnings: Tuple[str, ...] = ()
    errors: Tuple[str, ...] = ()


@dataclass(frozen=True)
class WorkspaceImportResult:
    """Result of validating or importing a local workspace bundle."""

    bundle_path: Path
    destination_root: Path
    format_version: str
    dry_run: bool
    files_planned: Tuple[BundleFileEntry, ...] = ()
    files_written: int = 0
    conflicts: Tuple[str, ...] = ()
    warnings: Tuple[str, ...] = ()
    errors: Tuple[str, ...] = ()
