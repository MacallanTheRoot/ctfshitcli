"""Integration tests for submission normalization, no POST replay, and bulk CSV resource safety."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

import pytest

from ctfshitcli.api_client import CTFdAPIClient
from ctfshitcli.flag_submitter import BulkSubmissionLimits, FlagSubmitter
from ctfshitcli.submission_outcomes import SubmissionOutcome
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.integration
@pytest.mark.parametrize(
    ("queued", "expected_outcome", "expected_correct"),
    [
        ({"status": 200, "payload": {"success": True, "data": {"status": "correct", "message": "Yes"}}}, SubmissionOutcome.CORRECT, True),
        ({"status": 200, "payload": {"success": True, "data": {"status": "incorrect", "message": "No"}}}, SubmissionOutcome.INCORRECT, False),
        ({"status": 200, "payload": {"success": True, "data": {"status": "already_solved", "message": "Done"}}}, SubmissionOutcome.ALREADY_SOLVED, False),
        ({"status": 200, "payload": {"success": True, "data": {"status": "paused", "message": "Paused"}}}, SubmissionOutcome.PAUSED, False),
        ({"status": 200, "payload": {"success": True, "data": {"status": "ratelimited", "message": "Wait"}}}, SubmissionOutcome.RATELIMITED, False),
        ({"status": 401, "payload": {"message": "Bad token"}}, SubmissionOutcome.ERROR, False),
        ({"status": 200, "payload": {"success": True, "data": ["not-dict"]}}, SubmissionOutcome.UNKNOWN, None),
        ({"status": 200, "payload": {"success": True, "data": {"status": "weird"}}}, SubmissionOutcome.UNKNOWN, None),
        ({"status": 200, "payload": {"success": False, "data": {"status": "correct"}}}, SubmissionOutcome.UNKNOWN, None),
        ({"status": 500, "payload": {"message": "Server err"}}, SubmissionOutcome.UNKNOWN, None),
        ({"status": 200, "body": ""}, SubmissionOutcome.UNKNOWN, None),
    ],
)
async def test_submit_single_flag_outcomes_and_no_post_replay(
    mock_ctfd_server: MockCTFdServer,
    queued: dict[str, Any],
    expected_outcome: SubmissionOutcome,
    expected_correct: bool | None,
) -> None:
    mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", **queued)

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=3) as client:
        submitter = FlagSubmitter(client)
        res = await submitter.submit_single_flag(1, "flag{test}")

    assert res.outcome == expected_outcome
    assert res.correct is expected_correct
    assert res.status == expected_outcome.value
    post_reqs = [r for r in mock_ctfd_server.requests if r.method == "POST"]
    assert len(post_reqs) == 1


@pytest.mark.integration
async def test_submit_single_flag_ambiguous_timeout_does_not_replay(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    gate = asyncio.Event()
    mock_ctfd_server.queue_response(
        "POST",
        "/api/v1/challenges/attempt",
        200,
        {"success": True, "data": {"status": "correct", "message": "Late"}},
        delay_event=gate,
    )

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", timeout=0.2, max_retries=3) as client:
        submitter = FlagSubmitter(client)
        res = await submitter.submit_single_flag(1, "flag{late}")

    gate.set()
    assert res.outcome == SubmissionOutcome.UNKNOWN
    assert res.indeterminate is True
    assert res.correct is None
    assert res.remote_response_received is False
    post_reqs = [r for r in mock_ctfd_server.requests if r.method == "POST"]
    assert len(post_reqs) == 1


@pytest.mark.integration
async def test_bulk_csv_resource_limits_and_special_file_rejection(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=0) as client:
        submitter = FlagSubmitter(client)

        # 1. Byte limit enforced before any HTTP request
        big_csv = tmp_path / "big.csv"
        big_csv.write_text("challenge_id,flag\n1,flag{" + ("a" * 200) + "}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="size limit"):
            await submitter.submit_bulk_flags(
                big_csv, jitter=False, limits=BulkSubmissionLimits(max_csv_bytes=64)
            )

        # 2. Visited row limit (including invalid/empty rows)
        rows_csv = tmp_path / "rows.csv"
        rows_csv.write_text("challenge_id,flag\n\n\n1,flag{a}\n2,flag{b}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="visited row limit"):
            await submitter.submit_bulk_flags(
                rows_csv, jitter=False, limits=BulkSubmissionLimits(max_visited_rows=3)
            )

        # 3. Accepted record limit
        rec_csv = tmp_path / "rec.csv"
        rec_csv.write_text("1,flag{a}\n2,flag{b}\n3,flag{c}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="record limit"):
            await submitter.submit_bulk_flags(
                rec_csv, jitter=False, limits=BulkSubmissionLimits(max_records=2)
            )

        # 4. Field length limit
        field_csv = tmp_path / "field.csv"
        field_csv.write_text("1,flag{" + ("x" * 50) + "}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="field exceeding"):
            await submitter.submit_bulk_flags(
                field_csv, jitter=False, limits=BulkSubmissionLimits(max_field_chars=20)
            )

        # 5. Flag length limit
        flag_csv = tmp_path / "flaglen.csv"
        flag_csv.write_text("1,flag{" + ("x" * 30) + "}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="flag exceeds"):
            await submitter.submit_bulk_flags(
                flag_csv, jitter=False, limits=BulkSubmissionLimits(max_flag_chars=15)
            )

        # 5b. csv.Error (e.g. parser field_size_limit) raises ValueError (not raw csv.Error)
        import csv as _csv

        orig_limit = _csv.field_size_limit()
        _csv.field_size_limit(10)
        try:
            err_csv = tmp_path / "csverr.csv"
            err_csv.write_text("1,flag{longer_than_ten}\n", encoding="utf-8")
            with pytest.raises(ValueError, match="Invalid CSV format"):
                await submitter.submit_bulk_flags(err_csv, jitter=False)
        finally:
            _csv.field_size_limit(orig_limit)

        # 6. Symlink & FIFO special file rejection without blocking
        if os.name == "posix":
            sym_csv = tmp_path / "sym.csv"
            sym_csv.symlink_to(rec_csv)
            with pytest.raises(ValueError, match="symlink"):
                await submitter.submit_bulk_flags(sym_csv, jitter=False)

            fifo_csv = tmp_path / "pipe.csv"
            os.mkfifo(fifo_csv)
            with pytest.raises(ValueError, match="non-regular"):
                await submitter.submit_bulk_flags(fifo_csv, jitter=False)

    # Zero HTTP requests were made for any rejected CSV
    assert mock_ctfd_server.requests == []


@pytest.mark.integration
async def test_bulk_headerless_csv_accurate_summary_and_cancellation(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    headerless = tmp_path / "headerless.csv"
    headerless.write_text(
        "1,flag{correct}\n"
        "2,flag{wrong}\n"
        "3,flag{already}\n"
        "1,flag{paused}\n"
        "2,flag{err}\n",
        encoding="utf-8",
    )
    mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 200, {"success": True, "data": {"status": "correct", "message": "OK"}})
    mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 200, {"success": True, "data": {"status": "incorrect", "message": "No"}})
    mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 200, {"success": True, "data": {"status": "already_solved", "message": "Already"}})
    mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 200, {"success": True, "data": {"status": "paused", "message": "Paused"}})
    mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 401, {"message": "Unauthorized"})

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=0) as client:
        submitter = FlagSubmitter(client)
        results, summary = await submitter.submit_bulk_flags(headerless, jitter=False)

    assert len(results) == 5
    assert summary["total"] == 5
    assert summary["submitted"] == 5
    assert summary["correct"] == 1
    assert summary["incorrect"] == 1
    assert summary["already_solved"] == 1
    assert summary["paused"] == 1
    assert summary["errors"] == 1
    assert summary["unprocessed"] == 0
    assert (
        summary["correct"]
        + summary["incorrect"]
        + summary["already_solved"]
        + summary["paused"]
        + summary["ratelimited"]
        + summary["errors"]
        + summary["ambiguous"]
    ) == summary["submitted"]

    # Cancellation propagates cleanly
    gate = asyncio.Event()
    mock_ctfd_server.queue_response(
        "POST",
        "/api/v1/challenges/attempt",
        200,
        {"success": True, "data": {"status": "correct", "message": "OK"}},
        delay_event=gate,
    )
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", timeout=5, max_retries=0) as client:
        submitter = FlagSubmitter(client)
        task = asyncio.create_task(submitter.submit_bulk_flags(headerless, jitter=False))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    gate.set()


@pytest.mark.integration
async def test_bulk_duration_budget_stops_cleanly_with_unprocessed_invariant(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csv_file = tmp_path / "budget.csv"
    csv_file.write_text("1,flag{correct}\n2,flag{wrong}\n3,flag{already}\n", encoding="utf-8")

    clock = {"now": 100.0}
    monkeypatch.setattr("ctfshitcli.flag_submitter.time.monotonic", lambda: clock["now"])

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=0) as client:
        submitter = FlagSubmitter(client)
        orig_submit = submitter.submit_single_flag

        async def _advancing_submit(cid: int, flag: str) -> Any:
            res = await orig_submit(cid, flag)
            clock["now"] += 20.0
            return res

        monkeypatch.setattr(submitter, "submit_single_flag", _advancing_submit)
        results, summary = await submitter.submit_bulk_flags(
            csv_file,
            jitter=False,
            limits=BulkSubmissionLimits(max_duration_seconds=10.0),
        )

    assert len(results) == 1
    assert summary["total"] == 3
    assert summary["submitted"] == 1
    assert summary["unprocessed"] == 2
    assert summary["skipped"] == summary["unprocessed"]
    assert summary["submitted"] + summary["unprocessed"] == summary["total"]


@pytest.mark.integration
async def test_bulk_active_deadline_applied_to_in_flight_operation(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    """PR #8 4900135154: Remaining bulk duration budget caps active name lookup and POST."""
    csv_file = tmp_path / "active_budget.csv"
    csv_file.write_text("1,flag{slow}\n", encoding="utf-8")

    # 1. Slow POST exceeding remaining bulk duration -> ambiguous outcome, 1 POST, no replay
    gate = asyncio.Event()
    mock_ctfd_server.queue_response(
        "POST",
        "/api/v1/challenges/attempt",
        200,
        {"success": True, "data": {"status": "correct", "message": "Late"}},
        delay_event=gate,
    )
    async with CTFdAPIClient(
        mock_ctfd_server.base_url, "ctfd_synthetic", timeout=5.0, operation_timeout=5.0, max_retries=0
    ) as client:
        submitter = FlagSubmitter(client)
        results, summary = await submitter.submit_bulk_flags(
            csv_file,
            jitter=False,
            limits=BulkSubmissionLimits(max_duration_seconds=0.12),
        )
    gate.set()
    assert len(results) == 1
    assert results[0].outcome == SubmissionOutcome.UNKNOWN
    assert summary["ambiguous"] == 1
    post_reqs = [r for r in mock_ctfd_server.requests if r.method == "POST"]
    assert len(post_reqs) == 1
