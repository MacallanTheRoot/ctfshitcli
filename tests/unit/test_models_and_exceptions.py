"""Unit tests for shared exception identity, inheritance, and result model contracts."""

from __future__ import annotations

from pathlib import Path

import pytest

from ctfshitcli import (
    api_client,
    cli_context,
    config_manager,
    exceptions,
    file_downloader,
    flag_submitter,
    models,
    offline_cache,
    submission_history,
    workspace_manager,
)
from ctfshitcli.submission_outcomes import SubmissionOutcome


@pytest.mark.unit
def test_relocated_exception_identity_and_inheritance() -> None:
    """Legacy exception imports preserve exact class identity (`is`) and hierarchy."""
    assert api_client.APIError is exceptions.APIError
    assert api_client.AuthenticationError is exceptions.AuthenticationError
    assert api_client.NotFoundError is exceptions.NotFoundError
    assert api_client.RateLimitError is exceptions.RateLimitError
    assert api_client.ServerError is exceptions.ServerError
    assert api_client.ResponseValidationError is exceptions.ResponseValidationError
    assert api_client.ResponseSizeError is exceptions.ResponseSizeError
    assert api_client.AmbiguousRequestError is exceptions.AmbiguousRequestError

    assert file_downloader.DownloadSecurityError is exceptions.DownloadSecurityError
    assert file_downloader.DownloadResourceLimitError is exceptions.DownloadResourceLimitError
    assert config_manager.WorkspaceConfigError is exceptions.WorkspaceConfigError

    assert offline_cache.OfflineCacheError is exceptions.OfflineCacheError
    assert offline_cache.CacheValidationError is exceptions.CacheValidationError
    assert offline_cache.CacheIdentityMismatchError is exceptions.CacheIdentityMismatchError
    assert offline_cache.CacheResourceLimitError is exceptions.CacheResourceLimitError
    assert offline_cache.CacheLockedError is exceptions.CacheLockedError
    assert offline_cache.CacheCorruptError is exceptions.CacheCorruptError

    assert issubclass(exceptions.AuthenticationError, exceptions.APIError)
    assert issubclass(exceptions.NotFoundError, exceptions.APIError)
    assert issubclass(exceptions.RateLimitError, exceptions.APIError)
    assert issubclass(exceptions.ServerError, exceptions.APIError)
    assert issubclass(exceptions.ResponseSizeError, exceptions.ResponseValidationError)
    assert issubclass(exceptions.ResponseValidationError, exceptions.APIError)
    assert issubclass(exceptions.AmbiguousRequestError, exceptions.APIError)
    assert issubclass(exceptions.DownloadResourceLimitError, exceptions.DownloadSecurityError)
    assert issubclass(exceptions.DownloadSecurityError, exceptions.APIError)
    assert issubclass(exceptions.WorkspaceConfigError, ValueError)
    assert issubclass(exceptions.CacheValidationError, (exceptions.OfflineCacheError, ValueError))
    assert issubclass(exceptions.CacheIdentityMismatchError, (exceptions.OfflineCacheError, ValueError))
    assert issubclass(exceptions.CacheResourceLimitError, (exceptions.OfflineCacheError, ValueError))
    assert issubclass(exceptions.CacheLockedError, (exceptions.OfflineCacheError, OSError))
    assert issubclass(exceptions.CacheCorruptError, (exceptions.OfflineCacheError, ValueError))


@pytest.mark.unit
def test_exception_constructors_and_attributes() -> None:
    """Exception constructors preserve status_code defaults and retry_after attributes."""
    auth_err = exceptions.AuthenticationError("denied")
    assert auth_err.status_code == 401
    assert str(auth_err) == "denied"

    nf_err = exceptions.NotFoundError("missing")
    assert nf_err.status_code == 404

    rl_err = exceptions.RateLimitError("slow down", retry_after=12.5)
    assert rl_err.status_code == 429
    assert rl_err.retry_after == 12.5

    srv_err = exceptions.ServerError("oops", status_code=503)
    assert srv_err.status_code == 503


@pytest.mark.unit
def test_relocated_model_and_slugify_identity() -> None:
    """Relocated models and workspace_manager.slugify preserve legacy import identity."""
    assert flag_submitter.FlagSubmissionResult is models.FlagSubmissionResult
    assert submission_history.HistoryLoadResult is models.HistoryLoadResult
    assert cli_context.slugify is workspace_manager.slugify


@pytest.mark.unit
def test_sensitive_values_redacted_in_model_repr() -> None:
    """Submitted flags and sensitive config values must not appear in model repr()."""
    secret_flag = "flag{super_secret_flag_value_12345}"
    sub_res = models.FlagSubmissionResult(
        challenge_id=7,
        challenge_name="Secret Chal",
        flag=secret_flag,
        success=True,
        correct=True,
        message="Correct",
        outcome=SubmissionOutcome.CORRECT,
        remote_response_received=True,
    )
    assert secret_flag not in repr(sub_res)

    manual_res = models.ManualSubmissionResult(
        challenge_id=7,
        submission=sub_res,
        auto_formatted=True,
        formatted_flag=secret_flag,
        exit_code=0,
    )
    assert secret_flag not in repr(manual_res)

    secret_token = "ctfd_very_secret_token_9876543210"
    cfg_res = models.ConfigUpdateResult(
        canonical_key="ctf_token",
        written_value=secret_token,
        safe_display_value="ctfd...3210",
        is_sensitive=True,
    )
    assert secret_token not in repr(cfg_res)


@pytest.mark.unit
def test_service_result_model_invariants() -> None:
    """Service result models enforce expected properties and defaults."""
    bulk_ok = models.BulkPullResult(total_challenges=2, scaffolded_count=2, challenges_with_files=1)
    assert bulk_ok.succeeded is True

    bulk_fail = models.BulkPullResult(
        total_challenges=2,
        scaffolded_count=1,
        challenges_with_files=0,
        failures=(models.ChallengePullFailure(challenge_id=2, challenge_name="Two", error="boom"),),
    )
    assert bulk_fail.succeeded is False

    sync_res = models.SyncOfflineResult(
        cached_count=3,
        event_origin="https://ctf.example.com:443",
        event_name="Demo",
        team_solves_available=False,
        warnings=("Continuing without team solve data: 500",),
    )
    assert sync_res.team_solve_count is None
    assert len(sync_res.warnings) == 1

    hist_res = models.HistoryLoadResult(attempts=[], status="missing", error=None, path=Path("attempts.json"))
    assert hist_res.status == "missing"

    stored_flag = "flag{history_secret_flag_value}"
    hist_with_flag = models.HistoryLoadResult(
        attempts=[{"challenge_id": 1, "flag": stored_flag, "result": "correct"}],
        status="ok",
        error=None,
        path=Path("attempts.json"),
    )
    assert stored_flag not in repr(hist_with_flag)

    lookup_with_flag = models.SubmissionHistoryLookupResult(
        challenge_id=1,
        status="ok",
        attempts=({"challenge_id": 1, "flag": stored_flag, "result": "correct"},),
    )
    assert stored_flag not in repr(lookup_with_flag)
