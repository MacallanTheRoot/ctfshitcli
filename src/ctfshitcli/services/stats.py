"""Read-only local workspace and team statistics service (``T7.5``)."""

from __future__ import annotations

import os
import stat
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ctfshitcli.models import (
    ActivitySummary,
    CategoryStatsRow,
    OfflineChallengeListResult,
    WorkspaceStatsReport,
    WorkspaceStatusLimits,
    WorkspaceStatusReport,
)
from ctfshitcli.services.challenges import list_challenges_offline
from ctfshitcli.services.profiles import resolve_profile_workspace
from ctfshitcli.services.status import collect_workspace_status
from ctfshitcli.submission_history import ATTEMPTS_FILENAME, load_attempts_result
from ctfshitcli.workspace_manager import CHALLENGE_META_FILENAME

__all__ = [
    "aggregate_challenge_records",
    "collect_workspace_stats",
    "compute_percentage",
    "localize_limitation",
]

_SKIP_DIRS = frozenset({".git", "__pycache__"})


def compute_percentage(numerator: Optional[int], denominator: Optional[int]) -> Optional[float]:
    """Compute a deterministic percentage rounded to 2 decimal places."""
    if numerator is None or denominator is None or denominator < 0:
        return None
    if denominator == 0:
        return 0.0
    return round((numerator / denominator) * 100.0, 2)


def aggregate_challenge_records(
    challenges: Sequence[Mapping[str, Any]],
) -> Tuple[Dict[str, Dict[str, int]], int, int, int, bool]:
    """Aggregate challenge dicts into category buckets and data-quality counters."""
    cat_map: Dict[str, Dict[str, int]] = defaultdict(
        lambda: {"total": 0, "solved": 0, "earned": 0, "points": 0}
    )
    duplicate_records = 0
    missing_category = 0
    partial_records = 0
    points_incomplete = False
    seen_ids: Set[int] = set()

    for ch in challenges:
        cid = ch.get("id")
        if isinstance(cid, int) and not isinstance(cid, bool):
            if cid in seen_ids:
                duplicate_records += 1
            else:
                seen_ids.add(cid)

        raw_cat = ch.get("category")
        if not isinstance(raw_cat, str) or not raw_cat.strip():
            missing_category += 1
            cat_name = "Uncategorized"
        else:
            cat_name = raw_cat.strip()

        raw_val = ch.get("value")
        if raw_val is None or isinstance(raw_val, bool) or not isinstance(raw_val, int):
            points_incomplete = True
            partial_records += 1
            pts = 0
        else:
            pts = max(0, raw_val)

        is_solved = (ch.get("solved_by_me") is True) or (ch.get("solved_by_team") is True)
        bucket = cat_map[cat_name]
        bucket["total"] += 1
        bucket["points"] += pts
        if is_solved:
            bucket["solved"] += 1
            bucket["earned"] += pts

    return dict(cat_map), duplicate_records, missing_category, partial_records, points_incomplete


def _parse_iso_instant(raw_ts: str) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp into an aware UTC datetime when possible."""
    text = raw_ts.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def localize_limitation(text: str) -> str:
    """Map canonical English limitation strings to the active i18n language."""
    import re

    from ctfshitcli.i18n import t

    exact_map = {
        "Profile lookup failed.": "stats.lim.profile_failed",
        "Individual member attribution is not inferred from team-only or local records.": "stats.lim.attribution",
        "Offline cache is stale; counts reflect the last local snapshot.": "stats.lim.cache_stale",
        "Offline cache uses a legacy schema without verified event provenance.": "stats.lim.cache_legacy",
        "Some cached challenges omit point values; point totals may be incomplete.": "stats.lim.points_incomplete",
        "Offline cache unavailable; statistics are derived solely from local .challenge.json directories.": "stats.lim.local_only",
        "Neither an offline cache nor local challenge directories were found.": "stats.lim.unavailable",
    }
    key = exact_map.get(text)
    if key is not None:
        return t(key)
    m_cat = re.fullmatch(
        r"(\d+) cached challenge\(s\) lacked a category and were grouped under Uncategorized\.",
        text,
    )
    if m_cat:
        return t("stats.lim.missing_category", count=int(m_cat.group(1)))
    m_dup = re.fullmatch(
        r"(\d+) duplicate challenge record\(s\) observed in local snapshot\.",
        text,
    )
    if m_dup:
        return t("stats.lim.duplicate_records", count=int(m_dup.group(1)))
    return text


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _resolve_profile_workspace(profile_name: str) -> Tuple[Optional[Path], Optional[str]]:
    try:
        return resolve_profile_workspace(profile_name), None
    except (FileNotFoundError, KeyError, ValueError, OSError) as exc:
        return None, str(exc)


def _scan_activity_summary(
    workspace_root: Path,
    *,
    max_dirs: int = 2000,
) -> Tuple[ActivitySummary, List[str]]:
    warnings: List[str] = []
    if not workspace_root.exists() or not workspace_root.is_dir():
        return ActivitySummary(available=False), warnings

    total_attempts = 0
    accepted_attempts = 0
    challenges_with_history = 0
    missing_ts = 0
    timestamps: List[str] = []
    visited = 0

    for root, dirs, files in os.walk(workspace_root, topdown=True, followlinks=False):
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in _SKIP_DIRS and not d.startswith(".") and not os.path.islink(os.path.join(root, d))
        )
        visited += 1
        if visited > max_dirs:
            warnings.append(f"Activity scan truncated after {max_dirs} directories.")
            break

        if ATTEMPTS_FILENAME not in files and CHALLENGE_META_FILENAME not in files:
            continue

        hist_path = Path(root) / ATTEMPTS_FILENAME
        if not os.path.lexists(hist_path):
            continue
        try:
            st = os.lstat(hist_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
        except OSError:
            continue

        result = load_attempts_result(Path(root))
        if result.status == "error":
            if result.error:
                warnings.append(result.error)
            continue
        if not result.attempts:
            continue

        challenges_with_history += 1
        for attempt in result.attempts:
            total_attempts += 1
            if isinstance(attempt, dict):
                raw_outcome = attempt.get("result")
                if not isinstance(raw_outcome, str) or not raw_outcome.strip():
                    raw_outcome = attempt.get("outcome")
                if isinstance(raw_outcome, str) and raw_outcome.strip().lower() in ("correct", "already_solved"):
                    accepted_attempts += 1
                raw_ts = attempt.get("submitted_at")
                if not isinstance(raw_ts, str) or not raw_ts.strip():
                    raw_ts = attempt.get("timestamp")
                if not isinstance(raw_ts, str) or not raw_ts.strip():
                    raw_ts = attempt.get("time")
                ts = raw_ts.strip() if isinstance(raw_ts, str) else ""
            else:
                ts = ""
            if ts:
                timestamps.append(ts)
            else:
                missing_ts += 1

    if challenges_with_history == 0:
        return ActivitySummary(available=False), warnings

    parsed_ts: List[Tuple[datetime, str]] = []
    for ts_val in timestamps:
        inst = _parse_iso_instant(ts_val)
        if inst is not None:
            parsed_ts.append((inst, ts_val))
    if parsed_ts and len(parsed_ts) == len(timestamps):
        parsed_ts.sort(key=lambda pair: pair[0])
        earliest_ts = parsed_ts[0][1]
        latest_ts = parsed_ts[-1][1]
    else:
        sorted_ts = sorted(timestamps)
        earliest_ts = sorted_ts[0] if sorted_ts else None
        latest_ts = sorted_ts[-1] if sorted_ts else None

    return (
        ActivitySummary(
            available=True,
            total_attempts=total_attempts,
            accepted_attempts=accepted_attempts,
            last_activity_at=latest_ts,
            earliest_activity_at=earliest_ts,
            challenges_with_history=challenges_with_history,
            missing_timestamp_count=missing_ts,
        ),
        warnings,
    )


def collect_workspace_stats(
    *,
    cwd: Optional[Path] = None,
    env_path: Optional[Path] = None,
    profile: Optional[str] = None,
    limits: Optional[WorkspaceStatusLimits] = None,
    preloaded_status: Optional[WorkspaceStatusReport] = None,
    preloaded_offline: Optional[OfflineChallengeListResult] = None,
) -> WorkspaceStatsReport:
    """Collect read-only local workspace and team statistics without inventing missing data."""
    target_cwd = cwd
    if profile is not None:
        prof_path, prof_err = _resolve_profile_workspace(profile)
        if prof_err is not None or prof_path is None:
            return WorkspaceStatsReport(
                generated_at=_utc_now_iso(),
                workspace_root=None,
                workspace_available=False,
                event_name=None,
                event_origin=None,
                data_source="unavailable",
                cache_status="unavailable",
                cache_available=False,
                cache_is_stale=None,
                cache_is_legacy=None,
                cache_last_sync_at=None,
                team_state=None,
                individual_attribution_available=False,
                total_challenges=None,
                completed_challenges=None,
                remaining_challenges=None,
                completion_pct=None,
                earned_points=None,
                total_points=None,
                points_pct=None,
                points_incomplete=False,
                local_challenges_total=None,
                local_challenges_solved=None,
                workspace_coverage_pct=None,
                limitations=("Profile lookup failed.",),
                errors=(prof_err or "Profile not found.",),
            )
        target_cwd = prof_path
        if env_path is None:
            candidate_env = prof_path / ".env"
            if candidate_env.exists():
                env_path = candidate_env

    status = (
        preloaded_status
        if preloaded_status is not None and profile is None
        else collect_workspace_status(cwd=target_cwd, env_path=env_path, limits=limits)
    )
    warnings: List[str] = list(status.warnings)
    errors: List[str] = list(status.errors)
    limitations: List[str] = [
        "Individual member attribution is not inferred from team-only or local records.",
    ]

    local_by_cat: Dict[str, Tuple[int, int]] = {
        row.category: (row.total, row.solved) for row in status.local_categories
    }

    duplicate_records = 0
    missing_category = 0
    partial_records = 0
    points_incomplete = False
    cache_cat_map: Dict[str, Dict[str, int]] = {}
    offline_ok = False
    snapshot_meta = None

    if status.cache_available and status.workspace_root is not None:
        offline_res = (
            preloaded_offline
            if preloaded_offline is not None and profile is None
            else list_challenges_offline(
                workspace_root=status.workspace_root,
                expected_origin=status.event_origin,
            )
        )
        warnings.extend(w for w in offline_res.warnings if w not in warnings)
        if offline_res.error and offline_res.error not in errors:
            errors.append(offline_res.error)

        if offline_res.status in ("ok", "empty_snapshot"):
            offline_ok = True
            snapshot_meta = offline_res.cache_meta
            (
                cache_cat_map,
                duplicate_records,
                missing_category,
                partial_records,
                points_incomplete,
            ) = aggregate_challenge_records(offline_res.challenges)

    eff_is_stale = snapshot_meta.is_stale if snapshot_meta is not None else status.cache_is_stale
    eff_is_legacy = snapshot_meta.is_legacy if snapshot_meta is not None else status.cache_is_legacy
    eff_last_sync = snapshot_meta.last_sync_at if snapshot_meta is not None else status.cache_last_sync_at
    eff_origin = (
        (snapshot_meta.event_origin if snapshot_meta is not None else status.cache_event_origin)
        or status.event_origin
    )
    eff_name = (
        (snapshot_meta.event_name if snapshot_meta is not None else status.cache_event_name)
        or status.event_name
    )
    eff_team_state = snapshot_meta.team_state if snapshot_meta is not None else status.cache_team_state

    if eff_is_stale:
        limitations.append("Offline cache is stale; counts reflect the last local snapshot.")
    if eff_is_legacy:
        limitations.append("Offline cache uses a legacy schema without verified event provenance.")
    if points_incomplete:
        limitations.append("Some cached challenges omit point values; point totals may be incomplete.")
    if missing_category > 0:
        limitations.append(f"{missing_category} cached challenge(s) lacked a category and were grouped under Uncategorized.")
    if duplicate_records > 0:
        limitations.append(f"{duplicate_records} duplicate challenge record(s) observed in local snapshot.")

    categories_out: List[CategoryStatsRow] = []
    if status.cache_available and offline_ok:
        all_cats = sorted(set(cache_cat_map.keys()) | set(local_by_cat.keys()), key=str.casefold)
        for cat in all_cats:
            cb = cache_cat_map.get(cat)
            lt, ls = local_by_cat.get(cat, (0, 0))
            if cb is not None:
                rem = max(0, cb["total"] - cb["solved"])
                categories_out.append(
                    CategoryStatsRow(
                        category=cat,
                        total=cb["total"],
                        completed=cb["solved"],
                        remaining=rem,
                        completion_pct=compute_percentage(cb["solved"], cb["total"]),
                        earned_points=cb["earned"],
                        total_points=cb["points"],
                        local_dirs_total=lt,
                        local_dirs_solved=ls,
                        source="merged" if cat in local_by_cat else "cache",
                    )
                )
            else:
                categories_out.append(
                    CategoryStatsRow(
                        category=cat,
                        total=None,
                        completed=None,
                        remaining=None,
                        completion_pct=None,
                        earned_points=None,
                        total_points=None,
                        local_dirs_total=lt,
                        local_dirs_solved=ls,
                        source="local",
                    )
                )

        total_ch = sum(cb["total"] for cb in cache_cat_map.values())
        completed_ch = sum(cb["solved"] for cb in cache_cat_map.values())
        remaining_ch = max(0, total_ch - completed_ch)
        earned_pts = sum(cb["earned"] for cb in cache_cat_map.values())
        total_pts = sum(cb["points"] for cb in cache_cat_map.values())
        data_source = "cache_and_local" if (status.local_challenges_total or 0) > 0 else "cache"
    elif status.cache_available:
        for row in status.cache_categories:
            lt, ls = local_by_cat.get(row.category, (0, 0))
            rem = max(0, row.total - row.solved)
            categories_out.append(
                CategoryStatsRow(
                    category=row.category,
                    total=row.total,
                    completed=row.solved,
                    remaining=rem,
                    completion_pct=compute_percentage(row.solved, row.total),
                    earned_points=None,
                    total_points=row.points,
                    local_dirs_total=lt,
                    local_dirs_solved=ls,
                    source="merged" if row.category in local_by_cat else "cache",
                )
            )
        total_ch = status.cache_challenges_total
        completed_ch = status.cache_challenges_solved
        remaining_ch = (
            max(0, total_ch - completed_ch)
            if total_ch is not None and completed_ch is not None
            else None
        )
        earned_pts = status.cache_earned_points
        total_pts = status.cache_total_points
        data_source = "cache_and_local" if (status.local_challenges_total or 0) > 0 else "cache"
    elif status.local_challenges_available and (status.local_challenges_total or 0) > 0:
        for cat in sorted(local_by_cat.keys(), key=str.casefold):
            lt, ls = local_by_cat[cat]
            categories_out.append(
                CategoryStatsRow(
                    category=cat,
                    total=lt,
                    completed=ls,
                    remaining=max(0, lt - ls),
                    completion_pct=compute_percentage(ls, lt),
                    earned_points=None,
                    total_points=None,
                    local_dirs_total=lt,
                    local_dirs_solved=ls,
                    source="local",
                )
            )
        total_ch = status.local_challenges_total
        completed_ch = status.local_challenges_solved
        remaining_ch = status.local_challenges_unsolved
        earned_pts = None
        total_pts = None
        data_source = "local"
        limitations.append("Offline cache unavailable; statistics are derived solely from local .challenge.json directories.")
    else:
        total_ch = None
        completed_ch = None
        remaining_ch = None
        earned_pts = None
        total_pts = None
        data_source = "unavailable"
        limitations.append("Neither an offline cache nor local challenge directories were found.")

    coverage_denom = total_ch if (status.cache_available and offline_ok) else status.cache_challenges_total
    coverage_pct: Optional[float] = None
    if (
        status.local_challenges_total is not None
        and status.cache_available
        and coverage_denom is not None
    ):
        coverage_pct = compute_percentage(status.local_challenges_total, coverage_denom)

    if status.workspace_root is not None:
        activity, act_warnings = _scan_activity_summary(status.workspace_root)
        warnings.extend(w for w in act_warnings if w not in warnings)
    else:
        activity = ActivitySummary(available=False)

    return WorkspaceStatsReport(
        generated_at=_utc_now_iso(),
        workspace_root=status.workspace_root,
        workspace_available=status.workspace_found,
        event_name=eff_name,
        event_origin=eff_origin,
        data_source=data_source,
        cache_status=status.cache_status,
        cache_available=status.cache_available,
        cache_is_stale=eff_is_stale,
        cache_is_legacy=eff_is_legacy,
        cache_last_sync_at=eff_last_sync,
        team_state=eff_team_state,
        individual_attribution_available=False,
        total_challenges=total_ch,
        completed_challenges=completed_ch,
        remaining_challenges=remaining_ch,
        completion_pct=compute_percentage(completed_ch, total_ch),
        earned_points=earned_pts,
        total_points=total_pts,
        points_pct=compute_percentage(earned_pts, total_pts),
        points_incomplete=points_incomplete,
        local_challenges_total=status.local_challenges_total,
        local_challenges_solved=status.local_challenges_solved,
        workspace_coverage_pct=coverage_pct,
        duplicate_records_count=duplicate_records,
        missing_category_count=missing_category,
        partial_records_count=partial_records,
        categories=tuple(categories_out),
        activity=activity,
        limitations=tuple(limitations),
        warnings=tuple(warnings),
        errors=tuple(errors),
    )
