"""Application service layer for ctfshitcli."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any, Dict, List, Tuple

if TYPE_CHECKING:
    from ctfshitcli.services.challenges import (
        build_cache_notes,
        build_download_policies,
        compute_challenge_stats,
        filter_offline_challenges,
        list_challenges_offline,
        list_challenges_online,
        pull_all_challenges,
        pull_single_challenge,
        resolve_pull_challenge_id,
        summarize_categories,
        validate_offline_search_query,
    )
    from ctfshitcli.services.configuration import update_workspace_setting
    from ctfshitcli.services.dayi_interop import load_dayi_report_summary
    from ctfshitcli.services.diagnostics import run_local_diagnostics
    from ctfshitcli.services.portability import export_workspace_bundle, import_workspace_bundle
    from ctfshitcli.services.profiles import (
        add_profile,
        list_profiles,
        remove_profile,
        resolve_profile_workspace,
        show_profile,
        use_profile,
    )
    from ctfshitcli.services.reporting import generate_local_report
    from ctfshitcli.services.stats import collect_workspace_stats
    from ctfshitcli.services.status import collect_workspace_status
    from ctfshitcli.services.submissions import (
        format_flag,
        lookup_submission_history,
        persist_local_submission_result,
        resolve_submission_target,
        submit_bulk_flags_workflow,
        submit_manual_flag,
    )
    from ctfshitcli.services.synchronization import parse_team_solve_ids, sync_offline_cache

_EXPORTS: Dict[str, Tuple[str, str]] = {
    "add_profile": ("ctfshitcli.services.profiles", "add_profile"),
    "build_cache_notes": ("ctfshitcli.services.challenges", "build_cache_notes"),
    "build_download_policies": ("ctfshitcli.services.challenges", "build_download_policies"),
    "collect_workspace_stats": ("ctfshitcli.services.stats", "collect_workspace_stats"),
    "collect_workspace_status": ("ctfshitcli.services.status", "collect_workspace_status"),
    "compute_challenge_stats": ("ctfshitcli.services.challenges", "compute_challenge_stats"),
    "export_workspace_bundle": ("ctfshitcli.services.portability", "export_workspace_bundle"),
    "filter_offline_challenges": ("ctfshitcli.services.challenges", "filter_offline_challenges"),
    "format_flag": ("ctfshitcli.services.submissions", "format_flag"),
    "generate_local_report": ("ctfshitcli.services.reporting", "generate_local_report"),
    "import_workspace_bundle": ("ctfshitcli.services.portability", "import_workspace_bundle"),
    "list_challenges_offline": ("ctfshitcli.services.challenges", "list_challenges_offline"),
    "list_challenges_online": ("ctfshitcli.services.challenges", "list_challenges_online"),
    "list_profiles": ("ctfshitcli.services.profiles", "list_profiles"),
    "load_dayi_report_summary": ("ctfshitcli.services.dayi_interop", "load_dayi_report_summary"),
    "lookup_submission_history": ("ctfshitcli.services.submissions", "lookup_submission_history"),
    "parse_team_solve_ids": ("ctfshitcli.services.synchronization", "parse_team_solve_ids"),
    "persist_local_submission_result": (
        "ctfshitcli.services.submissions",
        "persist_local_submission_result",
    ),
    "pull_all_challenges": ("ctfshitcli.services.challenges", "pull_all_challenges"),
    "pull_single_challenge": ("ctfshitcli.services.challenges", "pull_single_challenge"),
    "remove_profile": ("ctfshitcli.services.profiles", "remove_profile"),
    "resolve_profile_workspace": ("ctfshitcli.services.profiles", "resolve_profile_workspace"),
    "resolve_pull_challenge_id": ("ctfshitcli.services.challenges", "resolve_pull_challenge_id"),
    "resolve_submission_target": ("ctfshitcli.services.submissions", "resolve_submission_target"),
    "run_local_diagnostics": ("ctfshitcli.services.diagnostics", "run_local_diagnostics"),
    "show_profile": ("ctfshitcli.services.profiles", "show_profile"),
    "submit_bulk_flags_workflow": ("ctfshitcli.services.submissions", "submit_bulk_flags_workflow"),
    "submit_manual_flag": ("ctfshitcli.services.submissions", "submit_manual_flag"),
    "summarize_categories": ("ctfshitcli.services.challenges", "summarize_categories"),
    "sync_offline_cache": ("ctfshitcli.services.synchronization", "sync_offline_cache"),
    "update_workspace_setting": ("ctfshitcli.services.configuration", "update_workspace_setting"),
    "use_profile": ("ctfshitcli.services.profiles", "use_profile"),
    "validate_offline_search_query": ("ctfshitcli.services.challenges", "validate_offline_search_query"),
}

__all__ = [
    "add_profile",
    "build_cache_notes",
    "build_download_policies",
    "collect_workspace_stats",
    "collect_workspace_status",
    "compute_challenge_stats",
    "export_workspace_bundle",
    "filter_offline_challenges",
    "format_flag",
    "generate_local_report",
    "import_workspace_bundle",
    "list_challenges_offline",
    "list_challenges_online",
    "list_profiles",
    "load_dayi_report_summary",
    "lookup_submission_history",
    "parse_team_solve_ids",
    "persist_local_submission_result",
    "pull_all_challenges",
    "pull_single_challenge",
    "remove_profile",
    "resolve_profile_workspace",
    "resolve_pull_challenge_id",
    "resolve_submission_target",
    "run_local_diagnostics",
    "show_profile",
    "submit_bulk_flags_workflow",
    "submit_manual_flag",
    "summarize_categories",
    "sync_offline_cache",
    "update_workspace_setting",
    "use_profile",
    "validate_offline_search_query",
]


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    mod = importlib.import_module(mod_name)
    val = getattr(mod, attr_name)
    globals()[name] = val
    return val


def __dir__() -> List[str]:
    return sorted(set(globals().keys()) | set(__all__))
