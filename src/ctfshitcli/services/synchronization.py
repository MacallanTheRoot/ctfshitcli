"""Offline synchronization application service."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Optional, Set

from ctfshitcli.exceptions import (
    APIError,
    AuthenticationError,
    CacheIdentityMismatchError,
    OfflineCacheError,
)
from ctfshitcli.models import SyncOfflineResult

if TYPE_CHECKING:
    from ctfshitcli.adapters import OfflineSyncPlatformPort
    from ctfshitcli.offline_cache import CacheLimits


def parse_team_solve_ids(team_info: Any) -> Optional[Set[int]]:
    """Extract valid positive integer challenge IDs from a CTFd team solves payload."""
    if not isinstance(team_info, dict) or not isinstance(team_info.get("solves"), list):
        return None
    solves = team_info["solves"]
    parsed_ids: Set[int] = set()
    for item in solves:
        if isinstance(item, dict):
            cid = item.get("challenge_id")
            if isinstance(cid, int) and not isinstance(cid, bool) and cid > 0:
                parsed_ids.add(cid)
    if solves and not parsed_ids:
        return None
    return parsed_ids


async def sync_offline_cache(
    api: OfflineSyncPlatformPort,
    *,
    workspace_root: Path,
    ctf_url: str,
    ctf_name: str = "",
    cache_limits: Optional[CacheLimits] = None,
    on_warning: Optional[Callable[[str], None]] = None,
) -> SyncOfflineResult:
    """Fetch challenges and optional team solves, then atomically publish an OfflineCache snapshot.

    Propagates ``APIError`` (including ``AuthenticationError`` on challenge or team
    endpoints), ``OfflineCacheError``, ``sqlite3.Error``, ``OSError``, ``ValueError``,
    and ``asyncio.CancelledError``. Non-authentication ``APIError`` on the optional
    team-solves endpoint is recorded as a warning and does not abort publication.
    """
    import sqlite3

    from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin

    expected_origin = canonical_event_origin(ctf_url)
    api_base_url = getattr(api, "base_url", None)
    if isinstance(api_base_url, str) and api_base_url.strip():
        api_origin = canonical_event_origin(api_base_url)
        if api_origin != expected_origin:
            raise CacheIdentityMismatchError(
                f"API client origin ({api_origin}) does not match sync ctf_url origin ({expected_origin})."
            )

    challenges = await api.get_challenges()

    team_solves: Optional[Set[int]] = None
    warnings = []
    try:
        team_info = await api.get_team_solves()
        team_solves = parse_team_solve_ids(team_info)
    except AuthenticationError:
        raise
    except APIError as exc:
        msg = f"Continuing without team solve data: {exc}"
        warnings.append(msg)
        if on_warning is not None:
            on_warning(msg)

    try:
        with OfflineCache(workspace_root, limits=cache_limits, expected_origin=expected_origin) as cache:
            count = cache.replace_snapshot(
                challenges,
                solved_team_ids=team_solves,
                event_origin=expected_origin,
                event_name=ctf_name,
            )
    except (OfflineCacheError, sqlite3.Error, OSError, ValueError):
        raise

    return SyncOfflineResult(
        cached_count=count,
        event_origin=expected_origin,
        event_name=ctf_name,
        team_solves_available=team_solves is not None,
        team_solve_count=len(team_solves) if team_solves is not None else None,
        warnings=tuple(warnings),
    )
