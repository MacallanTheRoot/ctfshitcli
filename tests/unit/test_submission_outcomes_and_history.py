"""Unit tests for normalized submission outcomes and unified submission history."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from ctfshitcli import submission_history, ui_renderer
from ctfshitcli.api_client import (
    AmbiguousRequestError,
    APIError,
    AuthenticationError,
    NotFoundError,
    RateLimitError,
    ResponseSizeError,
    ResponseValidationError,
    ServerError,
)
from ctfshitcli.submission_outcomes import (
    EXIT_AMBIGUOUS,
    EXIT_API_ERROR,
    EXIT_NOT_ACCEPTED,
    EXIT_OK,
    EXIT_RATE_LIMITED_OR_PAUSED,
    SubmissionOutcome,
    bulk_exit_code,
    classify_submission_exception,
    normalize_submission_response,
    submit_exit_code,
)
from ctfshitcli.workspace_manager import add_challenge
from tests.fixtures.helpers import strip_ansi


@pytest.mark.unit
@pytest.mark.parametrize(
    ("payload", "expected_outcome", "expected_accepted", "expected_indeterminate"),
    [
        ({"success": True, "data": {"status": "correct", "message": "Correct"}}, SubmissionOutcome.CORRECT, True, False),
        ({"success": True, "data": {"status": "incorrect", "message": "Incorrect"}}, SubmissionOutcome.INCORRECT, False, False),
        ({"success": True, "data": {"status": "already_solved", "message": "Already"}}, SubmissionOutcome.ALREADY_SOLVED, False, False),
        ({"success": True, "data": {"status": "paused", "message": "Paused"}}, SubmissionOutcome.PAUSED, False, False),
        ({"success": True, "data": {"status": "ratelimited", "message": "Slow"}}, SubmissionOutcome.RATELIMITED, False, False),
        ({"success": True, "data": {"status": "rate_limited", "message": "Slow"}}, SubmissionOutcome.RATELIMITED, False, False),
        ({"success": False, "data": {"status": "correct", "message": "Conflict"}}, SubmissionOutcome.UNKNOWN, False, True),
        ({"success": False, "data": {"status": "already_solved", "message": "Conflict"}}, SubmissionOutcome.UNKNOWN, False, True),
        ({"success": True, "data": {"status": "mystery_state", "message": "?"}}, SubmissionOutcome.UNKNOWN, False, True),
        ({"success": True, "data": {}}, SubmissionOutcome.UNKNOWN, False, True),
        ({"success": True, "data": "not-a-dict"}, SubmissionOutcome.UNKNOWN, False, True),
        ({"success": True, "data": None}, SubmissionOutcome.UNKNOWN, False, True),
        ({"success": False, "message": "Invalid submission"}, SubmissionOutcome.ERROR, False, False),
        ("not-a-dict", SubmissionOutcome.UNKNOWN, False, True),
    ],
)
def test_normalize_submission_response_matrix(
    payload: Any,
    expected_outcome: SubmissionOutcome,
    expected_accepted: bool,
    expected_indeterminate: bool,
) -> None:
    norm = normalize_submission_response(payload)
    assert norm.outcome == expected_outcome
    assert norm.accepted is expected_accepted
    assert norm.indeterminate is expected_indeterminate


@pytest.mark.unit
def test_classify_submission_exception_and_exit_codes() -> None:
    assert classify_submission_exception(RateLimitError("429")).outcome == SubmissionOutcome.RATELIMITED
    assert classify_submission_exception(AuthenticationError("401")).outcome == SubmissionOutcome.ERROR
    assert classify_submission_exception(NotFoundError("404")).outcome == SubmissionOutcome.ERROR
    assert classify_submission_exception(APIError("400")).outcome == SubmissionOutcome.ERROR

    for amb_exc in (
        AmbiguousRequestError("timeout"),
        ServerError("500", status_code=500),
        ResponseValidationError("bad json"),
        ResponseSizeError("too big"),
    ):
        res = classify_submission_exception(amb_exc)
        assert res.outcome == SubmissionOutcome.UNKNOWN
        assert res.indeterminate is True
        assert res.remote_response_received is False

    assert submit_exit_code(SubmissionOutcome.CORRECT) == EXIT_OK
    assert submit_exit_code(SubmissionOutcome.ALREADY_SOLVED) == EXIT_OK
    assert submit_exit_code(SubmissionOutcome.INCORRECT) == EXIT_NOT_ACCEPTED
    assert submit_exit_code(SubmissionOutcome.PAUSED) == EXIT_RATE_LIMITED_OR_PAUSED
    assert submit_exit_code(SubmissionOutcome.RATELIMITED) == EXIT_RATE_LIMITED_OR_PAUSED
    assert submit_exit_code(SubmissionOutcome.ERROR) == EXIT_API_ERROR
    assert submit_exit_code(SubmissionOutcome.UNKNOWN) == EXIT_AMBIGUOUS

    assert bulk_exit_code({"errors": 0, "ambiguous": 0, "ratelimited": 0, "paused": 0, "unprocessed": 0}) == EXIT_OK
    assert bulk_exit_code({"errors": 1}) == EXIT_API_ERROR
    assert bulk_exit_code({"unprocessed": 2}) == EXIT_API_ERROR
    assert bulk_exit_code({"ambiguous": 1}) == EXIT_AMBIGUOUS
    assert bulk_exit_code({"ratelimited": 1}) == EXIT_RATE_LIMITED_OR_PAUSED


@pytest.mark.unit
def test_history_normalization_canonical_legacy_mixed_and_conflicting() -> None:
    # Canonical
    c = submission_history.normalize_history_record(
        {"result": "correct", "flag": "flag{a}", "source": "submit", "submitted_at": "2026-12-12T10:00:00Z", "message": "OK"}
    )
    assert c["result"] == "correct"
    assert c["submitted_at"] == "2026-12-12 10:00:00"

    # Legacy status / correct / time / timestamp
    l1 = submission_history.normalize_history_record(
        {"status": "already_solved", "flag": "flag{b}", "timestamp": "2026-12-12T11:00:00+00:00"}
    )
    assert l1["result"] == "already_solved"
    assert l1["submitted_at"] == "2026-12-12 11:00:00"

    l2 = submission_history.normalize_history_record(
        {"correct": True, "flag": "flag{c}", "time": "2026-12-12 12:00:00"}
    )
    assert l2["result"] == "correct"
    assert l2["submitted_at"] == "2026-12-12 12:00:00"

    # Conflicting fields must NEVER produce a false 'correct'
    conflict1 = submission_history.normalize_history_record(
        {"result": "incorrect", "correct": True, "flag": "flag{d}", "submitted_at": "bad-ts"}
    )
    assert conflict1["result"] == "unknown"
    assert conflict1["submitted_at"] == "bad-ts"

    conflict2 = submission_history.normalize_history_record(
        {"result": "correct", "correct": False, "flag": "flag{e}"}
    )
    assert conflict2["result"] == "unknown"
    assert conflict2["submitted_at"] == "—"

    # Non-dict malformed entry
    bad = submission_history.normalize_history_record("not-a-dict")
    assert bad["result"] == "error"
    assert bad["malformed"] is True


@pytest.mark.unit
def test_ui_renderer_delegates_and_renders_all_history_outcomes() -> None:
    records: list[Any] = [
        {"result": "correct", "flag": "flag{1}", "source": "submit", "submitted_at": "2026-12-12T01:00:00Z", "message": "Yes"},
        {"result": "incorrect", "flag": "flag{2}", "source": "watch", "submitted_at": "2026-12-12T02:00:00Z", "message": "No"},
        {"status": "already_solved", "flag": "flag{3}", "timestamp": "2026-12-12T03:00:00Z"},
        {"result": "paused", "flag": "flag{4}", "submitted_at": "2026-12-12T04:00:00Z", "message": "Paused"},
        {"result": "ratelimited", "flag": "flag{5}", "submitted_at": "2026-12-12T05:00:00Z", "message": "Wait"},
        {"result": "unknown", "flag": "flag{6}", "submitted_at": "2026-12-12T06:00:00Z", "message": "Unsure"},
        "malformed-entry",
    ]

    with ui_renderer.console.capture() as cap:
        ui_renderer.render_submission_history(records, challenge_id=42)
    out = strip_ansi(cap.get())
    assert "Correct" in out
    assert "Incorrect" in out
    assert "Already" in out and "Solved" in out
    assert "Paused" in out
    assert "Rate" in out and "Limited" in out
    assert "Unknown" in out
    assert "Malformed history entry" in out
    assert "Total attempts: 7" in out


@pytest.mark.unit
def test_history_renderer_truncation_note(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [
        {"result": "incorrect", "flag": f"flag{{{i}}}", "submitted_at": "2026-12-12T01:00:00Z"}
        for i in range(4)
    ]
    with monkeypatch.context() as mp:
        mp.setattr(submission_history, "MAX_RENDERED_ATTEMPTS", 2)
        with ui_renderer.console.capture() as cap:
            ui_renderer.render_submission_history(records, challenge_id=7)
    out = strip_ansi(cap.get())
    assert "Total attempts: 4 (showing newest 2 of 4)" in out


@pytest.mark.unit
def test_history_resource_limits_and_error_vs_missing_distinction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal_dir = tmp_path / "chal"
    chal_dir.mkdir()

    # Missing
    missing = submission_history.load_attempts_result(chal_dir)
    assert missing.status == "missing"

    # Empty result string is normalized to 'unknown', never stored as ""
    assert submission_history.log_attempt(chal_dir, 1, "chal", "flag{x}", "", "msg") is True
    loaded = submission_history.load_attempts_result(chal_dir)
    assert loaded.status == "ok"
    assert loaded.attempts[0]["result"] == "unknown"

    # Oversized flag rejected while preserving existing file
    orig_bytes = (chal_dir / submission_history.ATTEMPTS_FILENAME).read_bytes()
    assert submission_history.log_attempt(chal_dir, 1, "chal", "A" * 5000, "incorrect", "too long") is False
    assert (chal_dir / submission_history.ATTEMPTS_FILENAME).read_bytes() == orig_bytes

    # Record count cap respected without deleting existing history
    with monkeypatch.context() as mp:
        mp.setattr(submission_history, "MAX_ATTEMPTS_RECORDS", 1)
        assert submission_history.log_attempt(chal_dir, 1, "chal", "flag{y}", "incorrect", "over cap") is False
    assert (chal_dir / submission_history.ATTEMPTS_FILENAME).read_bytes() == orig_bytes

    # Corrupt file reports status='error' instead of masquerading as empty
    (chal_dir / submission_history.ATTEMPTS_FILENAME).write_text("{corrupt", encoding="utf-8")
    err_res = submission_history.load_attempts_result(chal_dir)
    assert err_res.status == "error"
    assert err_res.error is not None
    assert submission_history.load_attempts(chal_dir) == []


@pytest.mark.unit
def test_bounded_history_lookup_skips_symlinks_and_respects_depth(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = add_challenge("web/deep", challenge_id=88, workspace_root=temp_workspace)
    submission_history.log_attempt(created["root"], 88, "deep", "flag{ok}", "correct", "OK")

    if os.name == "posix":
        evil_dir = temp_workspace / "web" / "sym_dir"
        outside = temp_workspace.parent / "outside_dir"
        outside.mkdir()
        (outside / ".challenge.json").write_text(json.dumps({"id": 999}), encoding="utf-8")
        try:
            evil_dir.symlink_to(outside)
        except OSError:
            pass
        assert submission_history.find_attempts_result_for_challenge(temp_workspace, 999) is None

    found = submission_history.find_attempts_result_for_challenge(temp_workspace, 88)
    assert found is not None
    assert found[1].status == "ok"
    assert len(found[1].attempts) == 1

    # Entry-limit truncation returns an explicit error instead of None ("No Submissions")
    with monkeypatch.context() as mp:
        mp.setattr(submission_history, "MAX_HISTORY_LOOKUP_ENTRIES", 1)
        trunc = submission_history.find_attempts_result_for_challenge(temp_workspace, 99999)
    assert trunc is not None
    assert trunc[1].status == "error"
    assert "entry limit" in (trunc[1].error or "")

    # Depth-limit pruning returns an explicit error when unmatched, while within-depth matches succeed
    deep_dir = temp_workspace / "a" / "b" / "c" / "d"
    deep_dir.mkdir(parents=True)
    (deep_dir / ".challenge.json").write_text(json.dumps({"id": 777}), encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(submission_history, "MAX_HISTORY_LOOKUP_DEPTH", 2)
        depth_trunc = submission_history.find_attempts_result_for_challenge(temp_workspace, 777)
        within_depth = submission_history.find_attempts_result_for_challenge(temp_workspace, 88)
    assert depth_trunc is not None
    assert depth_trunc[1].status == "error"
    assert "depth limit" in (depth_trunc[1].error or "")
    assert within_depth is not None
    assert within_depth[1].status == "ok"


@pytest.mark.unit
def test_unrecognized_status_and_sensitive_value_redaction() -> None:
    echoed_flag = "CUSTOM_ECHOED_FLAG_VALUE_12345"
    echoed_token = "tok_live_custom_secret_98765"

    # Unrecognized status echoing a flag without message must not leak status into message/raw_status/error
    norm_unknown = normalize_submission_response(
        {"success": True, "data": {"status": echoed_flag}},
        sensitive_values=[echoed_flag, echoed_token],
    )
    assert norm_unknown.outcome == SubmissionOutcome.UNKNOWN
    assert norm_unknown.raw_status is None
    assert norm_unknown.message == "Unrecognized submission status."
    assert norm_unknown.error == "Unrecognized submission status"
    assert echoed_flag not in norm_unknown.message
    assert echoed_flag not in (norm_unknown.error or "")

    # Message echoing sensitive values is scrubbed while recognized statuses still classify
    norm_incorrect = normalize_submission_response(
        {"success": True, "data": {"status": "incorrect", "message": f"Bad {echoed_flag} with {echoed_token}"}},
        sensitive_values=[echoed_flag, echoed_token],
    )
    assert norm_incorrect.outcome == SubmissionOutcome.INCORRECT
    assert echoed_flag not in norm_incorrect.message
    assert echoed_token not in norm_incorrect.message
    assert "[REDACTED]" in norm_incorrect.message


@pytest.mark.parametrize("invalid_history", ['{"status": "invalid"}', "{malformed"])
def test_history_diagnostics_strip_control_characters(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, invalid_history: str
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX filename fixture")
    challenge = tmp_path / "history\ttest"
    challenge.mkdir()
    (challenge / submission_history.ATTEMPTS_FILENAME).write_text(invalid_history, encoding="utf-8")

    result = submission_history.load_attempts_result(challenge)

    assert result.status == "error" and result.error
    messages = [record.getMessage() for record in caplog.records]
    assert any("historytest" in message for message in messages)
    assert all("\t" not in message for message in messages)


@pytest.mark.parametrize(
    ("original", "expected"),
    [
        ("Authorization: Bearer\tdummy-history-value", "Authorization: Bearer[REDACTED]"),
        ("Authorization: Bearer\ndummy-history-value", "Authorization: Bearer[REDACTED]"),
        ("Authorization:\nBearer dummy-history-value", "Authorization:Bearer [REDACTED]"),
        ('Authorization: "Bearer     sample;opaque" next=ok',
         'Authorization: "Bearer     [REDACTED]" next=ok'),
        ("Authorization: Basic\r\n dummy fragment, next", "Authorization: Basic [REDACTED], next"),
        ('Authorization: "Bearer sample;opaque,fragment" next=ok',
         'Authorization: "Bearer [REDACTED]" next=ok'),
        ("'Authorization'='Basic sample;opaque' next=ok",
         "'Authorization'='Basic [REDACTED]' next=ok"),
        ("Authorization: Bearer\tdummy\tfragment; later", "Authorization: Bearer[REDACTED]; later"),
        ("Authorization: Bearer fixture;opaque; later", "Authorization: Bearer [REDACTED]; later"),
        (r'api_key="fixture\"opaque" next=ok', 'api_key=[REDACTED] next=ok'),
        (r"api_key='fixture\'opaque' next=ok", "api_key=[REDACTED] next=ok"),
        ("Authorization: Basic dummy fragment, next", "Authorization: Basic [REDACTED], next"),
        ("api_k\tey=dummy-history-value", "api_key=[REDACTED]"),
    ],
)
def test_history_diagnostics_preserve_redaction_when_stripping_controls(original: str, expected: str) -> None:
    assert submission_history._safe_history_diagnostic(original) == expected
