"""Flag submission and local submission history application services."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Callable, List, Optional, Tuple

from ctfshitcli import workspace_manager
from ctfshitcli.i18n import t
from ctfshitcli.models import (
    BulkSubmissionWorkflowResult,
    ChallengeIdentityResolution,
    FlagSubmissionResult,
    ManualSubmissionResult,
    SubmissionHistoryLookupResult,
)
from ctfshitcli.submission_outcomes import SubmissionOutcome, bulk_exit_code, submit_exit_code

if TYPE_CHECKING:
    from ctfshitcli.api_client import CTFdAPIClient
    from ctfshitcli.flag_submitter import BulkSubmissionLimits


def _extract_valid_cwd_challenge_id(cwd_meta: object) -> Optional[int]:
    if not isinstance(cwd_meta, dict):
        return None
    cwd_meta_id = cwd_meta.get("id")
    if isinstance(cwd_meta_id, int) and not isinstance(cwd_meta_id, bool) and cwd_meta_id > 0:
        return cwd_meta_id
    return None


def resolve_submission_target(
    challenge_id: Optional[int],
    *,
    cwd: Optional[Path] = None,
    event_url: Optional[str] = None,
) -> ChallengeIdentityResolution:
    """Resolve and validate challenge ID and local challenge-directory match status."""
    effective_cwd = cwd if cwd is not None else Path.cwd()
    cwd_meta = workspace_manager.detect_challenge_context(effective_cwd)
    valid_cwd_id = _extract_valid_cwd_challenge_id(cwd_meta)
    event_binding = workspace_manager.portable_event_binding(cwd_meta)
    event_matches = workspace_manager.portable_event_matches(cwd_meta, event_url)

    auto_detected = False
    detected_name: Optional[str] = None
    cid = challenge_id
    if cid is None:
        if valid_cwd_id is not None:
            if event_binding[0]:
                raise ValueError(t("challenge.restored_event_id_required"))
            cid = valid_cwd_id
            auto_detected = True
            detected_name = str((cwd_meta or {}).get("name", "?"))
        else:
            raise ValueError("Provide --id or run inside a challenge directory.")
    elif isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0:
        raise ValueError(f"Challenge ID must be a positive integer, got {cid!r}.")

    local_dir_matches = event_matches and valid_cwd_id is not None and valid_cwd_id == cid
    mismatch_warning: Optional[str] = None
    if not event_matches:
        mismatch_warning = t("submit.restored_event_local_preserved")
    elif cwd_meta is not None and not local_dir_matches:
        cwd_label = valid_cwd_id if valid_cwd_id is not None else "?"
        mismatch_warning = (
            f"Current directory belongs to challenge #{cwd_label}, "
            f"not #{cid}. Local history and metadata in {effective_cwd} will not be modified."
        )

    return ChallengeIdentityResolution(
        challenge_id=cid,
        auto_detected=auto_detected,
        detected_name=detected_name,
        local_dir_matches=local_dir_matches,
        cwd_challenge_id=valid_cwd_id,
        mismatch_warning=mismatch_warning,
        event_binding=event_binding,
    )


def format_flag(flag: str, flag_format: str) -> Tuple[str, bool]:
    """Apply configured flag_format prefix template if missing."""
    if flag_format and "{}" in flag_format:
        prefix = flag_format.split("{")[0]
        if not flag.startswith(prefix):
            return flag_format.format(flag), True
    return flag, False


def persist_local_submission_result(
    *,
    challenge_dir: Path,
    challenge_id: int,
    flag: str,
    submission: FlagSubmissionResult,
    expected_event_binding: Optional[Tuple[bool, object]] = None,
) -> Tuple[bool, Optional[bool], Tuple[str, ...]]:
    """Persist attempts.json and conditional .challenge.json updates for a matching directory."""
    from ctfshitcli import submission_history

    warnings: List[str] = []
    persisted_hist = submission_history.log_attempt(
        challenge_dir=challenge_dir,
        challenge_id=challenge_id,
        challenge_name=submission.challenge_name,
        flag=flag,
        result=submission.outcome.value,
        message=submission.message or submission.error or "",
        source="submit",
        expected_challenge_id=challenge_id,
        expected_event_binding=expected_event_binding,
    )
    submission.local_history_persisted = persisted_hist
    if not persisted_hist:
        warnings.append("Could not persist submission attempt to attempts.json.")

    metadata_persisted: Optional[bool] = None
    if submission.outcome in (SubmissionOutcome.CORRECT, SubmissionOutcome.ALREADY_SOLVED):
        try:
            if submission.outcome == SubmissionOutcome.CORRECT:
                updated = workspace_manager.update_challenge_meta(
                    challenge_dir=challenge_dir,
                    expected_challenge_id=challenge_id,
                    expected_event_binding=expected_event_binding,
                    solved=True,
                    flag=flag,
                )
            else:
                # Never overwrite an existing verified flag on an unverified already_solved response.
                updated = workspace_manager.update_challenge_meta(
                    challenge_dir=challenge_dir,
                    expected_challenge_id=challenge_id,
                    expected_event_binding=expected_event_binding,
                    solved=True,
                )
            metadata_persisted = updated
            submission.local_metadata_persisted = updated
            if not updated:
                warnings.append("Could not update .challenge.json: file not found.")
        except (ValueError, OSError) as exc:
            metadata_persisted = False
            submission.local_metadata_persisted = False
            warnings.append(f"Could not update .challenge.json: {exc}")

    return persisted_hist, metadata_persisted, tuple(warnings)


async def submit_manual_flag(
    api: CTFdAPIClient,
    flag: str,
    *,
    challenge_id: Optional[int] = None,
    cwd: Optional[Path] = None,
    flag_format: str = "",
    event_url: Optional[str] = None,
    allow_local_persistence: bool = True,
    require_local_match: bool = False,
    expected_event_binding: Optional[Tuple[bool, object]] = None,
    recheck_local_event: Optional[Callable[[], bool]] = None,
    on_remote_result: Optional[Callable[[FlagSubmissionResult], None]] = None,
) -> ManualSubmissionResult:
    """Execute manual flag submission and conditional local persistence."""
    from ctfshitcli.flag_submitter import FlagSubmitter

    effective_cwd = cwd if cwd is not None else Path.cwd()
    target = resolve_submission_target(challenge_id, cwd=effective_cwd, event_url=event_url)
    if require_local_match and (not target.local_dir_matches or target.event_binding[0]):
        raise ValueError(t("submit.inferred_target_changed"))
    formatted_flag, auto_formatted = format_flag(flag, flag_format)

    submitter = FlagSubmitter(api)
    submission = await submitter.submit_single_flag(target.challenge_id, formatted_flag)
    if on_remote_result is not None:
        on_remote_result(submission)

    local_history_persisted: Optional[bool] = None
    local_metadata_persisted: Optional[bool] = None
    local_warnings: Tuple[str, ...] = ()
    local_dir_matches = allow_local_persistence and target.local_dir_matches
    mismatch_warning = target.mismatch_warning
    if local_dir_matches:
        local_target = resolve_submission_target(target.challenge_id, cwd=effective_cwd, event_url=event_url)
        binding_changed = local_target.event_binding != target.event_binding or (
            expected_event_binding is not None and expected_event_binding != target.event_binding
        )
        local_dir_matches = local_target.local_dir_matches and not binding_changed
        if not local_target.local_dir_matches:
            mismatch_warning = local_target.mismatch_warning or (
                "Skipped local history because challenge metadata disappeared after submission."
            )
        elif binding_changed:
            mismatch_warning = t("submit.event_binding_changed")
    if local_dir_matches and recheck_local_event is not None and not recheck_local_event():
        local_dir_matches = False
        mismatch_warning = t("submit.local_event_mismatch")
    if local_dir_matches:
        local_history_persisted, local_metadata_persisted, local_warnings = persist_local_submission_result(
            challenge_dir=effective_cwd,
            challenge_id=target.challenge_id,
            flag=formatted_flag,
            submission=submission,
            expected_event_binding=target.event_binding,
        )

    return ManualSubmissionResult(
        challenge_id=target.challenge_id,
        submission=submission,
        auto_formatted=auto_formatted,
        formatted_flag=formatted_flag,
        local_dir_matches=local_dir_matches,
        mismatch_warning=mismatch_warning,
        local_history_persisted=local_history_persisted,
        local_metadata_persisted=local_metadata_persisted,
        local_warnings=local_warnings,
        exit_code=submit_exit_code(submission.outcome),
    )


async def submit_bulk_flags_workflow(
    api: CTFdAPIClient,
    *,
    csv_file_path: Path,
    jitter: bool = True,
    limits: Optional[BulkSubmissionLimits] = None,
) -> BulkSubmissionWorkflowResult:
    """Execute bulk CSV flag submission and compute CLI-compatible exit code."""
    from ctfshitcli.flag_submitter import FlagSubmitter

    submitter = FlagSubmitter(api)
    results, summary = await submitter.submit_bulk_flags(
        csv_file_path=csv_file_path,
        jitter=jitter,
        limits=limits,
    )
    return BulkSubmissionWorkflowResult(
        results=tuple(results),
        summary=summary,
        exit_code=bulk_exit_code(summary),
    )


def lookup_submission_history(
    *,
    workspace_root: Path,
    challenge_id: Optional[int] = None,
    cwd: Optional[Path] = None,
) -> SubmissionHistoryLookupResult:
    """Resolve challenge ID and load local submission attempts from CWD or workspace."""
    from ctfshitcli import submission_history

    effective_cwd = cwd if cwd is not None else Path.cwd()
    cwd_meta = workspace_manager.detect_challenge_context(effective_cwd)
    valid_cwd_id = _extract_valid_cwd_challenge_id(cwd_meta)

    cid = challenge_id
    if cid is None:
        if valid_cwd_id is not None:
            cid = valid_cwd_id
        else:
            raise ValueError("Provide --id or run inside a challenge directory.")
    elif isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0:
        raise ValueError(f"Challenge ID must be a positive integer, got {cid!r}.")

    if valid_cwd_id == cid:
        load_res = submission_history.load_attempts_result(effective_cwd)
        source_dir = effective_cwd
    else:
        found = submission_history.find_attempts_result_for_challenge(workspace_root, cid)
        if found is None:
            return SubmissionHistoryLookupResult(challenge_id=cid, status="missing")
        source_dir, load_res = found

    if load_res.status == "error":
        return SubmissionHistoryLookupResult(
            challenge_id=cid,
            status="error",
            source_dir=source_dir,
            error=load_res.error or "Could not read attempts.json.",
        )
    if load_res.status == "missing":
        return SubmissionHistoryLookupResult(
            challenge_id=cid,
            status="missing",
            source_dir=source_dir,
        )

    return SubmissionHistoryLookupResult(
        challenge_id=cid,
        status="ok",
        attempts=tuple(load_res.attempts),
        source_dir=source_dir,
    )
