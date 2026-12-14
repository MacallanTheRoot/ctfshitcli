"""Application service layer for ctfshitcli."""

from __future__ import annotations

from ctfshitcli.services.challenges import (
    build_cache_notes,
    build_download_policies,
    compute_challenge_stats,
    list_challenges_offline,
    list_challenges_online,
    pull_all_challenges,
    pull_single_challenge,
    resolve_pull_challenge_id,
    summarize_categories,
)
from ctfshitcli.services.configuration import update_workspace_setting
from ctfshitcli.services.submissions import (
    format_flag,
    lookup_submission_history,
    persist_local_submission_result,
    resolve_submission_target,
    submit_bulk_flags_workflow,
    submit_manual_flag,
)
from ctfshitcli.services.synchronization import parse_team_solve_ids, sync_offline_cache

__all__ = [
    "build_cache_notes",
    "build_download_policies",
    "compute_challenge_stats",
    "format_flag",
    "list_challenges_offline",
    "list_challenges_online",
    "lookup_submission_history",
    "parse_team_solve_ids",
    "persist_local_submission_result",
    "pull_all_challenges",
    "pull_single_challenge",
    "resolve_pull_challenge_id",
    "resolve_submission_target",
    "submit_bulk_flags_workflow",
    "submit_manual_flag",
    "summarize_categories",
    "sync_offline_cache",
    "update_workspace_setting",
]
