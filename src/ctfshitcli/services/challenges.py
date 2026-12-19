"""Challenge listing, category summary, and attachment pull application services."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence, Tuple

from ctfshitcli.exceptions import (
    APIError,
    CacheCorruptError,
    CacheIdentityMismatchError,
    CacheLockedError,
    CacheResourceLimitError,
    CacheValidationError,
    OfflineCacheError,
)
from ctfshitcli.models import (
    BulkPullResult,
    CategorySummaryResult,
    CategorySummaryRow,
    ChallengePullFailure,
    OfflineChallengeListResult,
    OnlineChallengeListResult,
    SinglePullResult,
)
from ctfshitcli.workspace_manager import add_challenge, detect_challenge_context, portable_event_matches, slugify

if TYPE_CHECKING:
    from ctfshitcli.adapters import OfflineSyncPlatformPort
    from ctfshitcli.api_client import CTFdAPIClient
    from ctfshitcli.archive_security import ArchiveLimits
    from ctfshitcli.file_downloader import DownloadBudget, DownloadLimits
    from ctfshitcli.offline_cache import CacheLimits, CacheMetadata


def _validate_positive_int_bound(value: Any, name: str, max_value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > max_value:
        raise ValueError(f"{name} must be an integer between 1 and {max_value}, got {value!r}")
    return value


def build_download_policies(
    *,
    max_file_mb: int = 256,
    max_total_mb: int = 1024,
    max_extract_mb: int = 256,
) -> Tuple[DownloadLimits, DownloadBudget, ArchiveLimits]:
    """Construct validated DownloadLimits, shared DownloadBudget, and ArchiveLimits."""
    from ctfshitcli.archive_security import ArchiveLimits
    from ctfshitcli.file_downloader import DownloadBudget, DownloadLimits

    _validate_positive_int_bound(max_file_mb, "max_file_mb", 4096)
    _validate_positive_int_bound(max_total_mb, "max_total_mb", 16384)
    _validate_positive_int_bound(max_extract_mb, "max_extract_mb", 8192)
    if max_file_mb > max_total_mb:
        raise ValueError("--max-file-mb cannot exceed --max-total-mb.")

    download_limits = DownloadLimits(
        max_file_bytes=max_file_mb * 1024 * 1024,
        max_total_bytes=max_total_mb * 1024 * 1024,
    )
    shared_budget = DownloadBudget(download_limits)

    if max_extract_mb != 256:
        extract_total_bytes = max_extract_mb * 1024 * 1024
        extract_file_bytes = (
            min(extract_total_bytes, max(100 * 1024 * 1024, extract_total_bytes))
            if max_extract_mb > 256
            else min(100 * 1024 * 1024, extract_total_bytes)
        )
        archive_limits = ArchiveLimits(
            max_archive_bytes=max(256 * 1024 * 1024, extract_total_bytes),
            max_file_bytes=extract_file_bytes,
            max_total_bytes=extract_total_bytes,
        )
    else:
        archive_limits = ArchiveLimits()

    return download_limits, shared_budget, archive_limits


def compute_challenge_stats(challenges: Sequence[Dict[str, Any]]) -> Tuple[int, int, int]:
    """Return (solved_count, earned_points, total_points) for a sequence of challenge dicts."""
    solved = 0
    earned = 0
    total = 0
    for ch in challenges:
        pts = ch.get("value") or 0
        total += pts
        if ch.get("solved_by_me") is True:
            solved += 1
            earned += pts
    return solved, earned, total


def build_cache_notes(cache_meta: CacheMetadata) -> Tuple[str, ...]:
    """Format human-readable cache provenance and freshness notes from CacheMetadata."""
    notes: List[str] = []
    if cache_meta.last_sync_at:
        notes.append(f"synced {cache_meta.last_sync_at}")
    if cache_meta.is_stale:
        notes.append("stale")
    if cache_meta.is_legacy:
        notes.append("legacy cache (unverified event provenance)")
    elif not cache_meta.event_origin:
        notes.append("unverified event provenance")
    if cache_meta.team_state == "unavailable":
        notes.append("team solves unavailable")
    elif cache_meta.team_state == "retained_stale":
        notes.append("team solves retained/stale")
    return tuple(notes)


MAX_OFFLINE_SEARCH_BYTES = 256
_VALID_SOLVED_FILTERS = frozenset({"solved", "unsolved"})


def validate_offline_search_query(search: Optional[str]) -> Optional[str]:
    """Validate an offline literal name-search query (bounded, no control chars, non-empty)."""
    if search is None:
        return None
    if not isinstance(search, str):
        raise ValueError("Search query must be a string.")
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in search):
        raise ValueError("Search query must not contain control characters.")
    cleaned = search.strip()
    if not cleaned:
        raise ValueError("Search query must not be empty.")
    try:
        encoded_len = len(cleaned.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("Search query must be valid UTF-8.") from exc
    if encoded_len > MAX_OFFLINE_SEARCH_BYTES:
        raise ValueError(
            f"Search query exceeds maximum length ({encoded_len} > {MAX_OFFLINE_SEARCH_BYTES} bytes)."
        )
    return cleaned


def filter_offline_challenges(
    challenges: Sequence[Dict[str, Any]],
    *,
    search: Optional[str] = None,
    solved_filter: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Filter cached challenges using literal case-insensitive substring and solved-state matching."""
    needle = validate_offline_search_query(search)
    if solved_filter is not None and solved_filter not in _VALID_SOLVED_FILTERS:
        raise ValueError(f"Invalid solved_filter {solved_filter!r}; expected 'solved', 'unsolved', or None.")

    needle_cf = needle.casefold() if needle is not None else None
    out: List[Dict[str, Any]] = []
    for ch in challenges:
        if needle_cf is not None:
            name_val = str(ch.get("name") or "")
            if needle_cf not in name_val.casefold():
                continue
        if solved_filter == "solved" and ch.get("solved_by_me") is not True:
            continue
        if solved_filter == "unsolved" and ch.get("solved_by_me") is True:
            continue
        out.append(ch)
    return out


CACHE_MISSING_WARNING = "Offline cache 'ctf_cache.db' is not present; run 'ctf sync --offline' to populate."
CACHE_EMPTY_WARNING = "Offline cache exists but contains 0 challenges."
_CACHE_STALE_WARNING = "Offline cache is stale; run 'ctf sync --offline' to refresh."
_CACHE_LEGACY_WARNING = "Legacy offline cache detected without verified event provenance."
_CACHE_ORIGIN_WARNING = "Offline cache has v1 metadata without a recorded event origin (unverified provenance)."
_CACHE_TEAM_UNAVAILABLE_WARNING = "Cached team solves are unavailable (personal solves only)."
_CACHE_TEAM_STALE_WARNING = "Cached team solves are retained from an older sync."
CACHE_SNAPSHOT_WARNINGS = frozenset({
    CACHE_MISSING_WARNING, CACHE_EMPTY_WARNING, _CACHE_STALE_WARNING, _CACHE_LEGACY_WARNING, _CACHE_ORIGIN_WARNING,
    _CACHE_TEAM_UNAVAILABLE_WARNING, _CACHE_TEAM_STALE_WARNING,
})


def build_cache_warnings(cache_meta: CacheMetadata) -> Tuple[str, ...]:
    """Build warnings shared by the cache listing and workspace status."""
    warnings: List[str] = []
    if cache_meta.is_stale:
        warnings.append(_CACHE_STALE_WARNING)
    if cache_meta.is_legacy:
        warnings.append(_CACHE_LEGACY_WARNING)
    elif not cache_meta.event_origin:
        warnings.append(_CACHE_ORIGIN_WARNING)
    if cache_meta.team_state == "unavailable":
        warnings.append(_CACHE_TEAM_UNAVAILABLE_WARNING)
    elif cache_meta.team_state == "retained_stale":
        warnings.append(_CACHE_TEAM_STALE_WARNING)
    return tuple(warnings)


def list_challenges_offline(
    *,
    workspace_root: Path,
    expected_origin: Optional[str],
    category: Optional[str] = None,
    search: Optional[str] = None,
    solved_filter: Optional[str] = None,
    cache_limits: Optional[CacheLimits] = None,
) -> OfflineChallengeListResult:
    """Inspect and read challenges from the local SQLite offline cache without network calls."""
    import os
    import sqlite3

    from ctfshitcli.offline_cache import CACHE_SCHEMA_VERSION, OfflineCache, get_cache_path

    clean_search = validate_offline_search_query(search)
    if solved_filter is not None and solved_filter not in _VALID_SOLVED_FILTERS:
        raise ValueError(f"Invalid solved_filter {solved_filter!r}; expected 'solved', 'unsolved', or None.")

    if not os.path.lexists(get_cache_path(workspace_root)):
        return OfflineChallengeListResult(
            status="missing",
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            cache_status="missing",
            error="Offline cache 'ctf_cache.db' is missing; run 'ctf sync --offline' first.",
        )

    in_query = False
    try:
        with OfflineCache(workspace_root, limits=cache_limits, read_only=True, expected_origin=expected_origin) as cache:
            in_query = True
            challenges, cache_meta = cache.get_challenges_with_metadata(category)
    except CacheIdentityMismatchError as exc:
        return OfflineChallengeListResult(
            status="error",
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            cache_status="identity_mismatch",
            error=str(exc),
        )
    except CacheResourceLimitError as exc:
        return OfflineChallengeListResult(
            status="error",
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            cache_status="oversized",
            error=str(exc),
        )
    except CacheLockedError as exc:
        return OfflineChallengeListResult(
            status="error",
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            cache_status="locked",
            error=str(exc),
        )
    except CacheCorruptError as exc:
        c_status = "invalid_schema" if exc.reason == "invalid_schema" else "corrupt"
        return OfflineChallengeListResult(
            status="error",
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            cache_status=c_status,
            error=str(exc),
        )
    except CacheValidationError as exc:
        if exc.reason in ("unsafe_path", "invalid_schema", "invalid_data"):
            c_status = exc.reason
        else:
            c_status = "invalid_data" if in_query else "unsafe_path"
        return OfflineChallengeListResult(
            status="error",
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            cache_status=c_status,
            error=str(exc),
        )
    except (OfflineCacheError, sqlite3.DatabaseError) as exc:
        return OfflineChallengeListResult(
            status="error",
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            cache_status="corrupt",
            error=str(exc),
        )
    except OSError as exc:
        return OfflineChallengeListResult(
            status="error",
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            cache_status="unsafe_path",
            error=str(exc),
        )

    if not cache_meta.is_legacy and cache_meta.schema_version != CACHE_SCHEMA_VERSION:
        return OfflineChallengeListResult(
            status="error",
            cache_meta=cache_meta,
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            dataset_total_count=cache_meta.row_count,
            cache_status="invalid_schema",
            error=(
                f"Unsupported cache schema_version {cache_meta.schema_version!r} "
                f"(expected {CACHE_SCHEMA_VERSION!r})."
            ),
        )

    warnings = build_cache_warnings(cache_meta)
    notes = build_cache_notes(cache_meta)

    if cache_meta.row_count == 0:
        return OfflineChallengeListResult(
            status="empty_snapshot",
            cache_meta=cache_meta,
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            dataset_total_count=0,
            cache_status="empty",
            cache_notes=notes,
            warnings=warnings,
        )

    filtered = filter_offline_challenges(
        challenges,
        search=clean_search,
        solved_filter=solved_filter,
    )

    if not filtered:
        return OfflineChallengeListResult(
            status="empty_filtered",
            cache_meta=cache_meta,
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
            dataset_total_count=cache_meta.row_count,
            cache_status="ok",
            cache_notes=notes,
            warnings=warnings,
        )

    solved, earned, total = compute_challenge_stats(filtered)
    return OfflineChallengeListResult(
        status="ok",
        challenges=tuple(filtered),
        cache_meta=cache_meta,
        category=category,
        search=clean_search,
        solved_filter=solved_filter,
        dataset_total_count=cache_meta.row_count,
        solved_count=solved,
        earned_points=earned,
        total_points=total,
        cache_status="ok",
        cache_notes=notes,
        warnings=warnings,
    )


async def list_challenges_online(
    api: OfflineSyncPlatformPort,
    *,
    category: Optional[str] = None,
) -> OnlineChallengeListResult:
    """Fetch visible challenges from CTFd and optionally filter case-insensitively by category."""
    all_challenges = await api.get_challenges()
    if category:
        target = category.lower()
        filtered = [c for c in all_challenges if (c.get("category") or "").lower() == target]
    else:
        filtered = list(all_challenges)

    solved, earned, total = compute_challenge_stats(filtered)
    return OnlineChallengeListResult(
        challenges=tuple(filtered),
        category=category,
        solved_count=solved,
        earned_points=earned,
        total_points=total,
    )


async def summarize_categories(api: OfflineSyncPlatformPort) -> CategorySummaryResult:
    """Aggregate challenge counts, solves, and points grouped by category."""
    challenges = await api.get_challenges()
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ch in challenges:
        groups[ch.get("category", "Uncategorized")].append(ch)

    rows: List[CategorySummaryRow] = []
    for cat in sorted(groups):
        chs = groups[cat]
        solved = sum(1 for c in chs if c.get("solved_by_me"))
        pts = sum(c.get("value", 0) for c in chs)
        rows.append(
            CategorySummaryRow(
                category=cat,
                total=len(chs),
                solved=solved,
                remaining=len(chs) - solved,
                points=pts,
            )
        )
    return CategorySummaryResult(rows=tuple(rows), total_challenges=len(challenges))


def resolve_pull_challenge_id(
    challenge_id: Optional[int],
    *,
    cwd: Optional[Path] = None,
    event_url: Optional[str] = None,
) -> Tuple[int, Optional[str]]:
    """Resolve an explicit challenge ID or auto-detect from .challenge.json in cwd."""
    if challenge_id is not None:
        if isinstance(challenge_id, bool) or not isinstance(challenge_id, int) or challenge_id <= 0:
            raise ValueError(f"Challenge ID must be a positive integer, got {challenge_id!r}.")
        return challenge_id, None

    meta = detect_challenge_context(cwd)
    if meta and meta.get("id"):
        if not portable_event_matches(meta, event_url):
            from ctfshitcli.i18n import t

            raise ValueError(t("challenge.restored_event_id_required"))
        raw_id = meta["id"]
        if not isinstance(raw_id, bool) and isinstance(raw_id, int) and raw_id > 0:
            return raw_id, str(meta.get("name", "?"))
        if isinstance(raw_id, str):
            stripped = raw_id.strip()
            if stripped.isascii() and stripped.isdigit():
                parsed_id = int(stripped)
                if parsed_id > 0:
                    return parsed_id, str(meta.get("name", "?"))

    raise ValueError("Provide --id, run inside a challenge directory, or use --all.")


async def pull_single_challenge(
    api: CTFdAPIClient,
    *,
    challenge_id: int,
    dest_dir: Path,
    overwrite: bool = False,
    show_progress: bool = False,
    extract: bool = False,
    delete_archive: bool = False,
    download_limits: Optional[DownloadLimits] = None,
    budget: Optional[DownloadBudget] = None,
    archive_limits: Optional[ArchiveLimits] = None,
    auto_detected_name: Optional[str] = None,
) -> SinglePullResult:
    """Download attachments for a single challenge into dest_dir."""
    from ctfshitcli import file_downloader
    from ctfshitcli.archive_security import ArchiveLimits
    from ctfshitcli.file_downloader import DownloadBudget, DownloadLimits

    if isinstance(challenge_id, bool) or not isinstance(challenge_id, int) or challenge_id <= 0:
        raise ValueError(f"Challenge ID must be a positive integer, got {challenge_id!r}.")

    active_limits = (
        download_limits
        if download_limits is not None
        else (budget.limits if budget is not None else DownloadLimits())
    )
    active_budget = budget if budget is not None else DownloadBudget(active_limits)
    active_archive_limits = archive_limits or ArchiveLimits()
    initial_failed_count = len(active_budget.failed_files)

    try:
        downloaded = await file_downloader.download_challenge_files(
            api,
            challenge_id,
            dest_dir,
            overwrite,
            show_progress=show_progress,
            extract=extract,
            delete_archive=delete_archive,
            limits=active_limits,
            budget=active_budget,
            archive_limits=active_archive_limits,
        )
        return SinglePullResult(
            challenge_id=challenge_id,
            dest_dir=dest_dir,
            downloaded_files=tuple(downloaded),
            failed_files=tuple(active_budget.failed_files[initial_failed_count:]),
            auto_detected_name=auto_detected_name,
        )
    except ValueError as exc:
        return SinglePullResult(
            challenge_id=challenge_id,
            dest_dir=dest_dir,
            downloaded_files=(),
            failed_files=tuple(active_budget.failed_files[initial_failed_count:]),
            no_files_message=str(exc),
            auto_detected_name=auto_detected_name,
        )


async def pull_all_challenges(
    api: CTFdAPIClient,
    *,
    workspace_root: Path,
    overwrite: bool = False,
    extract: bool = False,
    delete_archive: bool = False,
    download_limits: Optional[DownloadLimits] = None,
    budget: Optional[DownloadBudget] = None,
    archive_limits: Optional[ArchiveLimits] = None,
    on_fetch_complete: Optional[Callable[[int], None]] = None,
    on_challenge_start: Optional[Callable[[str, str], None]] = None,
    on_challenge_done: Optional[Callable[[], None]] = None,
    on_warning: Optional[Callable[[str], None]] = None,
    on_error: Optional[Callable[[Any, str, str], None]] = None,
) -> BulkPullResult:
    """Scaffold all visible CTFd challenges and download their attachments under a shared budget."""
    import asyncio

    from ctfshitcli import file_downloader
    from ctfshitcli.archive_security import ArchiveLimits
    from ctfshitcli.file_downloader import DownloadBudget, DownloadLimits

    challenges = await api.get_challenges()
    total = len(challenges)
    if on_fetch_complete is not None:
        on_fetch_complete(total)

    if not challenges:
        return BulkPullResult(total_challenges=0, scaffolded_count=0, challenges_with_files=0)

    active_limits = (
        download_limits
        if download_limits is not None
        else (budget.limits if budget is not None else DownloadLimits())
    )
    shared_budget = budget if budget is not None else DownloadBudget(active_limits)
    active_archive_limits = archive_limits or ArchiveLimits()

    scaffolded = 0
    files_dl = 0
    failures: List[ChallengePullFailure] = []
    warnings: List[str] = []

    for ch in challenges:
        ch_id = ch.get("id")
        ch_name = ch.get("name", f"challenge-{ch_id}")
        ch_cat = ch.get("category", "misc")
        cat_slug = slugify(ch_cat)
        ch_slug = slugify(ch_name)
        ch_path = f"{cat_slug}/{ch_slug}"

        if on_challenge_start is not None:
            on_challenge_start(cat_slug, ch_slug)

        try:
            created = add_challenge(
                challenge_path=ch_path,
                challenge_id=ch_id,
                points=ch.get("value"),
                workspace_root=workspace_root,
            )
            scaffolded += 1

            if shared_budget.exhausted:
                msg = f"#{ch_id} download skipped: {shared_budget.exhaustion_reason}"
                warnings.append(msg)
                if on_warning is not None:
                    on_warning(msg)
                continue

            if isinstance(ch_id, bool) or not isinstance(ch_id, int) or ch_id <= 0:
                raise ValueError(f"Invalid challenge ID {ch_id!r} for {ch_name!r}")

            try:
                dl = await file_downloader.download_challenge_files(
                    api_client=api,
                    challenge_id=ch_id,
                    dest_dir=created["root"],
                    overwrite=overwrite,
                    show_progress=False,
                    extract=extract,
                    delete_archive=delete_archive,
                    limits=active_limits,
                    budget=shared_budget,
                    archive_limits=active_archive_limits,
                )
                if dl:
                    files_dl += 1
            except ValueError:
                pass
            except APIError as dl_err:
                msg = f"#{ch_id} file download: {dl_err}"
                warnings.append(msg)
                if on_warning is not None:
                    on_warning(msg)

        except asyncio.CancelledError:
            raise
        except Exception as err:
            err_str = str(err)
            failures.append(ChallengePullFailure(challenge_id=ch_id, challenge_name=str(ch_name), error=err_str))
            if on_error is not None:
                on_error(ch_id, str(ch_name), err_str)
        finally:
            if on_challenge_done is not None:
                on_challenge_done()

    return BulkPullResult(
        total_challenges=total,
        scaffolded_count=scaffolded,
        challenges_with_files=files_dl,
        failures=tuple(failures),
        warnings=tuple(warnings),
        budget_exhausted=shared_budget.exhausted,
        budget_exhaustion_reason=shared_budget.exhaustion_reason,
    )
