"""Typed platform and local workspace adapter boundaries (`T7.2`).

Stdlib-only module at import time (zero Click, Rich, aiohttp, sqlite3, or
Pydantic imports). Provides explicit ``Protocol`` contracts, capability metadata,
static built-in adapter descriptors, and a read-only ``LocalWorkspaceAdapter``
that delegates lazily to existing local application services.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Protocol, Tuple, runtime_checkable

if TYPE_CHECKING:
    from ctfshitcli.models import (
        DoctorReport,
        OfflineChallengeListResult,
        ProfileListResult,
        WorkspaceStatsReport,
        WorkspaceStatusReport,
    )
    from ctfshitcli.services.dayi_interop import DayiReportSummary

__all__ = [
    "BUILTIN_PLATFORM_ADAPTERS",
    "CTFD_PLATFORM_CAPABILITIES",
    "AdapterDescriptor",
    "ChallengeCatalogSource",
    "LocalWorkspaceAdapter",
    "LocalWorkspaceReaderPort",
    "OfflineSyncPlatformPort",
    "PlatformCapabilities",
    "TeamSolvesSource",
    "get_builtin_platform_adapter",
]


@dataclass(frozen=True)
class PlatformCapabilities:
    """Explicit capability flags declared by a CTF platform adapter."""

    platform_id: str
    display_name: str
    supports_team_solves: bool
    supports_hints: bool
    supports_scoreboard: bool
    supports_attachments: bool
    supports_flag_submission: bool
    read_only_only: bool = False


@dataclass(frozen=True)
class AdapterDescriptor:
    """Static metadata descriptor for an explicitly registered built-in adapter."""

    platform_id: str
    display_name: str
    capabilities: PlatformCapabilities
    module_path: str
    is_builtin: bool = True


@runtime_checkable
class ChallengeCatalogSource(Protocol):
    """Read-only async challenge catalog boundary for platform adapters."""

    base_url: str

    async def get_challenges(self) -> List[Dict[str, Any]]:
        """Return normalized challenge dictionaries from the platform."""
        ...

    async def get_challenge(self, challenge_id: int) -> Dict[str, Any]:
        """Return detailed metadata for a single challenge ID."""
        ...


@runtime_checkable
class TeamSolvesSource(Protocol):
    """Optional team-solves read boundary for platform adapters."""

    async def get_team_solves(self) -> Optional[Dict[str, Any]]:
        """Return team solves payload or None when team mode is unavailable."""
        ...


@runtime_checkable
class OfflineSyncPlatformPort(ChallengeCatalogSource, TeamSolvesSource, Protocol):
    """Composite read/sync boundary required by offline synchronization & listing."""


@runtime_checkable
class LocalWorkspaceReaderPort(Protocol):
    """Read-only local workspace, cache, diagnostics, and profile boundary."""

    def get_status(
        self,
        *,
        cwd: Optional[Path] = None,
        env_path: Optional[Path] = None,
    ) -> WorkspaceStatusReport:
        """Collect read-only local workspace and offline cache status."""
        ...

    def list_offline_challenges(
        self,
        *,
        workspace_root: Path,
        expected_origin: Optional[str] = None,
        category: Optional[str] = None,
        search: Optional[str] = None,
        solved_filter: Optional[str] = None,
    ) -> OfflineChallengeListResult:
        """Read and filter challenges from the local SQLite offline cache."""
        ...

    def run_diagnostics(
        self,
        *,
        cwd: Optional[Path] = None,
        env_path: Optional[Path] = None,
    ) -> DoctorReport:
        """Run read-only local environment and workspace diagnostics."""
        ...

    def list_profiles(self) -> ProfileListResult:
        """List registered local workspace profiles without mutating state."""
        ...

    def read_dayi_report_summary(self, report_path: Path) -> DayiReportSummary:
        """Read and validate a local DayiStegoSolver ``report-v1.json`` summary."""
        ...

    def get_stats(
        self,
        *,
        cwd: Optional[Path] = None,
        env_path: Optional[Path] = None,
        profile: Optional[str] = None,
    ) -> WorkspaceStatsReport:
        """Collect read-only local workspace and team statistics."""
        ...


class LocalWorkspaceAdapter:
    """Concrete read-only local workspace adapter backed by existing services."""

    def get_status(
        self,
        *,
        cwd: Optional[Path] = None,
        env_path: Optional[Path] = None,
    ) -> WorkspaceStatusReport:
        from ctfshitcli.services.status import collect_workspace_status

        return collect_workspace_status(cwd=cwd, env_path=env_path)

    def list_offline_challenges(
        self,
        *,
        workspace_root: Path,
        expected_origin: Optional[str] = None,
        category: Optional[str] = None,
        search: Optional[str] = None,
        solved_filter: Optional[str] = None,
    ) -> OfflineChallengeListResult:
        from ctfshitcli.services.challenges import list_challenges_offline

        return list_challenges_offline(
            workspace_root=workspace_root,
            expected_origin=expected_origin,
            category=category,
            search=search,
            solved_filter=solved_filter,
        )

    def run_diagnostics(
        self,
        *,
        cwd: Optional[Path] = None,
        env_path: Optional[Path] = None,
    ) -> DoctorReport:
        from ctfshitcli.services.diagnostics import run_local_diagnostics

        return run_local_diagnostics(cwd=cwd, env_path=env_path)

    def list_profiles(self) -> ProfileListResult:
        from ctfshitcli.services.profiles import list_profiles

        return list_profiles()

    def read_dayi_report_summary(self, report_path: Path) -> DayiReportSummary:
        from ctfshitcli.services.dayi_interop import load_dayi_report_summary

        return load_dayi_report_summary(report_path)

    def get_stats(
        self,
        *,
        cwd: Optional[Path] = None,
        env_path: Optional[Path] = None,
        profile: Optional[str] = None,
    ) -> WorkspaceStatsReport:
        from ctfshitcli.services.stats import collect_workspace_stats

        return collect_workspace_stats(cwd=cwd, env_path=env_path, profile=profile)


CTFD_PLATFORM_CAPABILITIES = PlatformCapabilities(
    platform_id="ctfd",
    display_name="CTFd",
    supports_team_solves=True,
    supports_hints=True,
    supports_scoreboard=True,
    supports_attachments=True,
    supports_flag_submission=True,
    read_only_only=False,
)

BUILTIN_PLATFORM_ADAPTERS: Tuple[AdapterDescriptor, ...] = (
    AdapterDescriptor(
        platform_id="ctfd",
        display_name="CTFd",
        capabilities=CTFD_PLATFORM_CAPABILITIES,
        module_path="ctfshitcli.api_client",
        is_builtin=True,
    ),
)


def get_builtin_platform_adapter(platform_id: str) -> AdapterDescriptor:
    """Look up an explicitly registered built-in platform adapter descriptor by ID."""
    normalized = platform_id.strip().lower()
    for descriptor in BUILTIN_PLATFORM_ADAPTERS:
        if descriptor.platform_id == normalized:
            return descriptor
    raise KeyError(f"Unknown built-in platform adapter: {platform_id!r}")
