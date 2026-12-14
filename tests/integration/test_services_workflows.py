"""Direct application service workflow tests (no Click, no CliRunner, no sys.exit)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path

import pytest

from ctfshitcli import file_downloader
from ctfshitcli.api_client import CTFdAPIClient
from ctfshitcli.exceptions import APIError, AuthenticationError, CacheIdentityMismatchError
from ctfshitcli.flag_submitter import BulkSubmissionLimits
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin, get_cache_path
from ctfshitcli.services import (
    build_download_policies,
    list_challenges_offline,
    list_challenges_online,
    lookup_submission_history,
    parse_team_solve_ids,
    persist_local_submission_result,
    pull_all_challenges,
    pull_single_challenge,
    resolve_pull_challenge_id,
    submit_bulk_flags_workflow,
    submit_manual_flag,
    summarize_categories,
    sync_offline_cache,
    update_workspace_setting,
)
from ctfshitcli.submission_history import ATTEMPTS_FILENAME, load_attempts
from ctfshitcli.submission_outcomes import (
    EXIT_AMBIGUOUS,
    EXIT_API_ERROR,
    EXIT_NOT_ACCEPTED,
    EXIT_OK,
    EXIT_RATE_LIMITED_OR_PAUSED,
    SubmissionOutcome,
)
from ctfshitcli.workspace_manager import add_challenge, init_workspace
from tests.fixtures.mock_ctfd_server import MockCTFdServer


def _make_ws(tmp_path: Path, mock_server: MockCTFdServer, name: str = "ws") -> Path:
    ws = tmp_path / name
    ws.mkdir(parents=True, exist_ok=True)
    init_workspace(ws, mock_server.base_url, "ctfd_synthetic_token", "Mock CTF")
    return ws


@pytest.mark.integration
async def test_sync_offline_cache_success_optional_team_and_auth_failures(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    ws = _make_ws(tmp_path, mock_ctfd_server)

    # 1. Full sync with team solves
    warnings: list[str] = []
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        res = await sync_offline_cache(
            api,
            workspace_root=ws,
            ctf_url=mock_ctfd_server.base_url,
            ctf_name="Mock CTF",
            on_warning=warnings.append,
        )
    assert res.cached_count == 3
    assert res.team_solves_available is True
    assert res.team_solve_count == 2
    assert warnings == []
    assert sum(1 for r in mock_ctfd_server.requests if r.method == "GET" and r.path == "/api/v1/challenges") == 1
    assert sum(1 for r in mock_ctfd_server.requests if r.method == "GET" and r.path == "/api/v1/teams/me") == 1

    # 2. Optional team solves 500 -> warning recorded, snapshot still published
    mock_ctfd_server.queue_response("GET", "/api/v1/teams/me", 500, {"message": "Team API down"})
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token", max_retries=0) as api:
        res_no_team = await sync_offline_cache(
            api,
            workspace_root=ws,
            ctf_url=mock_ctfd_server.base_url,
            ctf_name="Mock CTF",
        )
    assert res_no_team.cached_count == 3
    assert res_no_team.team_solves_available is False
    assert len(res_no_team.warnings) == 1

    # 3. AuthenticationError on team solves aborts without publishing
    mock_ctfd_server.queue_response("GET", "/api/v1/teams/me", 401, {"message": "Unauthorized"})
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        with pytest.raises(AuthenticationError):
            await sync_offline_cache(
                api,
                workspace_root=ws,
                ctf_url=mock_ctfd_server.base_url,
                ctf_name="Mock CTF",
            )

    # 4. Event identity mismatch raises CacheIdentityMismatchError BEFORE any API call or DB write
    fresh_ws = tmp_path / "ws_fresh_mismatch"
    fresh_ws.mkdir()
    before_reqs = len(mock_ctfd_server.requests)
    with pytest.raises(CacheIdentityMismatchError):
        async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
            await sync_offline_cache(
                api,
                workspace_root=fresh_ws,
                ctf_url="https://other-event.example.com",
                ctf_name="Other",
            )
    assert len(mock_ctfd_server.requests) == before_reqs
    assert not get_cache_path(fresh_ws).exists()

    # 5. parse_team_solve_ids treats non-empty invalid list as None, empty list as set()
    assert parse_team_solve_ids({"solves": []}) == set()
    assert parse_team_solve_ids({"solves": [{"challenge_id": None}]}) is None


@pytest.mark.integration
async def test_sync_offline_cache_valid_empty_and_corrupt_rollback(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    ws_empty = _make_ws(tmp_path, mock_ctfd_server, "ws_empty")
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 200, {"success": True, "data": []})
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        res = await sync_offline_cache(
            api,
            workspace_root=ws_empty,
            ctf_url=mock_ctfd_server.base_url,
            ctf_name="EmptyCTF",
        )
    assert res.cached_count == 0

    # Corrupt DB fails cleanly without false success
    get_cache_path(ws_empty).write_bytes(b"not a sqlite database")
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        with pytest.raises((sqlite3.Error, ValueError)):
            await sync_offline_cache(
                api,
                workspace_root=ws_empty,
                ctf_url=mock_ctfd_server.base_url,
                ctf_name="EmptyCTF",
            )


@pytest.mark.unit
def test_list_challenges_offline_states(tmp_path: Path) -> None:
    ws = tmp_path / "ws_offline"
    ws.mkdir()
    origin = canonical_event_origin("https://ctf.example.com")

    missing = list_challenges_offline(workspace_root=ws, expected_origin=origin)
    assert missing.status == "missing"

    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot([], solved_team_ids=set(), event_origin=origin, event_name="Offline")
    empty_snap = list_challenges_offline(workspace_root=ws, expected_origin=origin)
    assert empty_snap.status == "empty_snapshot"

    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [
                {"id": 1, "name": "WebOne", "category": "web", "value": 100, "solved_by_me": True},
                {"id": 2, "name": "CryptoTwo", "category": "crypto", "value": 250, "solved_by_me": False},
            ],
            solved_team_ids=None,
            event_origin=origin,
            event_name="Offline",
        )

    filtered_empty = list_challenges_offline(workspace_root=ws, expected_origin=origin, category="pwn")
    assert filtered_empty.status == "empty_filtered"

    ok = list_challenges_offline(workspace_root=ws, expected_origin=origin)
    assert ok.status == "ok"
    assert len(ok.challenges) == 2
    assert ok.solved_count == 1
    assert ok.earned_points == 100
    assert ok.total_points == 350
    assert "team solves retained/stale" in ok.cache_notes

    mismatch = list_challenges_offline(
        workspace_root=ws,
        expected_origin=canonical_event_origin("https://different.example.com"),
    )
    assert mismatch.status == "error"
    assert mismatch.error is not None


@pytest.mark.integration
async def test_challenges_online_list_categories_and_pulls(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = _make_ws(tmp_path, mock_ctfd_server)

    dl_limits, budget, arch_limits = build_download_policies(max_file_mb=1, max_total_mb=1, max_extract_mb=16)
    assert dl_limits.max_file_bytes == 1024 * 1024
    assert arch_limits.max_total_bytes == 16 * 1024 * 1024
    with pytest.raises(ValueError, match="cannot exceed"):
        build_download_policies(max_file_mb=10, max_total_mb=5)

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        online_all = await list_challenges_online(api)
        assert len(online_all.challenges) == 3

        online_web = await list_challenges_online(api, category="WEB")
        assert len(online_web.challenges) == 1
        assert online_web.challenges[0]["name"] == "Easy SQLi"

        cats = await summarize_categories(api)
        assert cats.total_challenges == 3
        assert [r.category for r in cats.rows] == ["crypto", "pwn", "web"]

        # Single pull with no files -> ValueError converted to no_files_message
        mock_ctfd_server.challenge_overrides[3] = {"id": 3, "name": "NoFiles", "files": [], "description": ""}
        single_none = await pull_single_challenge(api, challenge_id=3, dest_dir=tmp_path / "out_none")
        assert single_none.no_files_message is not None
        assert single_none.downloaded_files == ()

        # Single pull with partial failure surfaces failed_files; 404 propagates APIError
        mock_ctfd_server.challenge_overrides[99] = {
            "id": 99,
            "name": "Partial",
            "files": ["/files/ok_part.bin", "/files/too_big_part.bin"],
            "description": "",
        }
        mock_ctfd_server.queue_response("GET", "/files/ok_part.bin", 200, raw_body=b"OK" * 512)
        mock_ctfd_server.queue_response(
            "GET",
            "/files/too_big_part.bin",
            200,
            raw_body=b"X" * (2 * 1024 * 1024),
            headers={"Content-Length": str(2 * 1024 * 1024)},
        )
        single_part = await pull_single_challenge(
            api,
            challenge_id=99,
            dest_dir=tmp_path / "out_partial",
            download_limits=dl_limits,
            budget=build_download_policies(max_file_mb=1, max_total_mb=1)[1],
        )
        assert len(single_part.downloaded_files) == 1
        assert len(single_part.failed_files) == 1

        mock_ctfd_server.queue_response("GET", "/api/v1/challenges/404", 404, {"message": "Not found"})
        with pytest.raises(APIError):
            await pull_single_challenge(api, challenge_id=404, dest_dir=tmp_path / "out_404")

    # Bulk pull with shared budget exhaustion still scaffolds remaining challenges
    mock_ctfd_server.challenge_overrides[1] = {
        "id": 1,
        "name": "One",
        "files": ["/files/one.bin"],
        "description": "",
    }
    mock_ctfd_server.challenge_overrides[2] = {
        "id": 2,
        "name": "Two",
        "files": ["/files/two.bin"],
        "description": "",
    }
    mock_ctfd_server.queue_response("GET", "/files/one.bin", 200, raw_body=b"A" * (700 * 1024))
    mock_ctfd_server.queue_response("GET", "/files/two.bin", 200, raw_body=b"B" * (700 * 1024))

    seen_budgets: list[object] = []
    orig_dcf = file_downloader.download_challenge_files

    async def _spy_dcf(*args: object, **kwargs: object) -> list[Path]:
        seen_budgets.append(kwargs.get("budget"))
        return await orig_dcf(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(file_downloader, "download_challenge_files", _spy_dcf)

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        bulk_res = await pull_all_challenges(
            api,
            workspace_root=ws,
            download_limits=dl_limits,
            budget=budget,
            archive_limits=arch_limits,
        )
    assert bulk_res.total_challenges == 3
    assert bulk_res.scaffolded_count == 3
    assert bulk_res.challenges_with_files == 1
    assert bulk_res.budget_exhausted is True
    assert bulk_res.succeeded is True
    assert len(seen_budgets) >= 2
    assert all(b is budget for b in seen_budgets)

    # Re-pull preserves existing solved=True and verified flag in .challenge.json
    chal1_meta_path = ws / "web" / "easy-sqli" / ".challenge.json"
    meta_before = json.loads(chal1_meta_path.read_text(encoding="utf-8"))
    meta_before["solved"] = True
    meta_before["flag"] = "flag{verified_existing}"
    chal1_meta_path.write_text(json.dumps(meta_before), encoding="utf-8")

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        repull_res = await pull_all_challenges(api, workspace_root=ws)
    assert repull_res.succeeded is True
    meta_after = json.loads(chal1_meta_path.read_text(encoding="utf-8"))
    assert meta_after["solved"] is True
    assert meta_after["flag"] == "flag{verified_existing}"


@pytest.mark.integration
async def test_pull_all_challenges_propagates_cancellation(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = _make_ws(tmp_path, mock_ctfd_server)

    async def _cancel_dcf(*args: object, **kwargs: object) -> list[Path]:
        raise asyncio.CancelledError("cancelled")

    monkeypatch.setattr(file_downloader, "download_challenge_files", _cancel_dcf)

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        with pytest.raises(asyncio.CancelledError):
            await pull_all_challenges(api, workspace_root=ws)


@pytest.mark.integration
async def test_submit_manual_flag_outcomes_and_persistence_separation(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = _make_ws(tmp_path, mock_ctfd_server)
    chal1_dir = add_challenge("web/chal1", challenge_id=1, points=100, workspace_root=ws)["root"]
    chal2_dir = add_challenge("crypto/chal2", challenge_id=2, points=200, workspace_root=ws)["root"]

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        # 1. Incorrect -> EXIT_NOT_ACCEPTED, logs history, does not mark solved
        res_inc = await submit_manual_flag(api, "flag{wrong}", cwd=chal1_dir)
        assert res_inc.submission.outcome == SubmissionOutcome.INCORRECT
        assert res_inc.exit_code == EXIT_NOT_ACCEPTED
        assert res_inc.local_history_persisted is True
        assert load_attempts(chal1_dir)[-1]["result"] == "incorrect"

        # 2. Paused -> EXIT_RATE_LIMITED_OR_PAUSED
        mock_ctfd_server.queue_response(
            "POST",
            "/api/v1/challenges/attempt",
            200,
            {"success": True, "data": {"status": "paused", "message": "Paused"}},
        )
        res_paused = await submit_manual_flag(api, "flag{any}", cwd=chal1_dir)
        assert res_paused.exit_code == EXIT_RATE_LIMITED_OR_PAUSED

        # 3. 401 -> EXIT_API_ERROR
        mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 401, {"message": "Bad token"})
        res_err = await submit_manual_flag(api, "flag{any}", cwd=chal1_dir)
        assert res_err.exit_code == EXIT_API_ERROR

        # 4. 500 -> EXIT_AMBIGUOUS, no POST replay (exactly 4 POSTs so far)
        mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 500, {"message": "Server err"})
        res_amb = await submit_manual_flag(api, "flag{any}", cwd=chal1_dir)
        assert res_amb.exit_code == EXIT_AMBIGUOUS
        assert (
            sum(1 for r in mock_ctfd_server.requests if r.method == "POST" and r.path == "/api/v1/challenges/attempt")
            == 4
        )

        # 5. Mismatch (--id 2 in chal1_dir) -> does not touch chal1_dir
        before_count = len(load_attempts(chal1_dir))
        res_mismatch = await submit_manual_flag(api, "flag{correct}", challenge_id=2, cwd=chal1_dir)
        assert res_mismatch.local_dir_matches is False
        assert res_mismatch.mismatch_warning is not None
        assert len(load_attempts(chal1_dir)) == before_count

        # 6. already_solved marks solved=True without overwriting flag=None
        res_already = await submit_manual_flag(api, "flag{already}", cwd=chal2_dir)
        assert res_already.exit_code == EXIT_OK
        assert res_already.local_metadata_persisted is True
        meta2 = json.loads((chal2_dir / ".challenge.json").read_text(encoding="utf-8"))
        assert meta2["solved"] is True
        assert meta2["flag"] is None

        # 7. Confirmed correct with flag_format auto-formatting
        res_ok = await submit_manual_flag(api, "flag{correct}", cwd=chal1_dir, flag_format="flag{}")
        assert res_ok.auto_formatted is False

        mock_ctfd_server.queue_response(
            "POST",
            "/api/v1/challenges/attempt",
            200,
            {"success": True, "data": {"status": "correct", "message": "Correct"}},
        )
        res_ok2 = await submit_manual_flag(api, "correct", cwd=chal1_dir, flag_format="flag{}")
        assert res_ok2.auto_formatted is True
        assert res_ok2.submission.outcome == SubmissionOutcome.CORRECT
        assert res_ok2.local_metadata_persisted is True

        # 8. Failed history append preserves remote outcome and records local warning
        (chal1_dir / ATTEMPTS_FILENAME).unlink()
        (chal1_dir / ATTEMPTS_FILENAME).mkdir()
        mock_ctfd_server.queue_response(
            "POST",
            "/api/v1/challenges/attempt",
            200,
            {"success": True, "data": {"status": "correct", "message": "Correct"}},
        )
        res_hist_fail = await submit_manual_flag(api, "flag{correct}", cwd=chal1_dir)
        assert res_hist_fail.submission.outcome == SubmissionOutcome.CORRECT
        assert res_hist_fail.local_history_persisted is False
        assert any("attempts.json" in w for w in res_hist_fail.local_warnings)

        # 8b. Failed metadata update preserves remote outcome and records local warning
        (chal1_dir / ".challenge.json").unlink()
        mock_ctfd_server.queue_response(
            "POST",
            "/api/v1/challenges/attempt",
            200,
            {"success": True, "data": {"status": "correct", "message": "Correct"}},
        )
        res_meta_fail = await submit_manual_flag(api, "flag{correct}", challenge_id=1, cwd=chal1_dir)
        assert res_meta_fail.submission.outcome == SubmissionOutcome.CORRECT

        # Force local_dir_matches=True while update_challenge_meta fails
        (chal1_dir / ".challenge.json").write_text(
            json.dumps({"id": 1, "name": "chal1", "solved": False, "flag": None}),
            encoding="utf-8",
        )
        monkeypatch.setattr(
            "ctfshitcli.workspace_manager.update_challenge_meta",
            lambda *a, **kw: (_ for _ in ()).throw(OSError("meta disk full")),
        )
        mock_ctfd_server.queue_response(
            "POST",
            "/api/v1/challenges/attempt",
            200,
            {"success": True, "data": {"status": "correct", "message": "Correct"}},
        )
        res_meta_err = await submit_manual_flag(api, "flag{correct}", cwd=chal1_dir)
        assert res_meta_err.submission.outcome == SubmissionOutcome.CORRECT
        assert res_meta_err.local_metadata_persisted is False
        assert any(".challenge.json" in w for w in res_meta_err.local_warnings)

        # 9. Lookup submission history (missing, ok, and corrupt error)
        hist_missing = lookup_submission_history(workspace_root=ws, challenge_id=999, cwd=ws)
        assert hist_missing.status == "missing"

        hist_ok = lookup_submission_history(workspace_root=ws, challenge_id=2, cwd=chal2_dir)
        assert hist_ok.status == "ok"
        assert len(hist_ok.attempts) == 1

        (chal2_dir / ATTEMPTS_FILENAME).write_text("{broken json", encoding="utf-8")
        hist_err = lookup_submission_history(workspace_root=ws, challenge_id=2, cwd=chal2_dir)
        assert hist_err.status == "error"
        assert hist_err.error is not None


@pytest.mark.integration
async def test_submit_bulk_flags_workflow_and_configuration_service(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    ws = _make_ws(tmp_path, mock_ctfd_server)
    csv_path = tmp_path / "flags.csv"
    csv_path.write_text("challenge_id,flag\n1,flag{correct}\n", encoding="utf-8")

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        bulk_res = await submit_bulk_flags_workflow(api, csv_file_path=csv_path, jitter=False)
    assert bulk_res.exit_code == EXIT_OK
    assert bulk_res.summary["correct"] == 1

    # CSV limit rejection via BulkSubmissionLimits
    over_csv = tmp_path / "over.csv"
    over_csv.write_text("challenge_id,flag\n1,flag{a}\n2,flag{b}\n", encoding="utf-8")
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        with pytest.raises(ValueError, match="maximum accepted record limit"):
            await submit_bulk_flags_workflow(
                api,
                csv_file_path=over_csv,
                jitter=False,
                limits=BulkSubmissionLimits(max_records=1),
            )

    # Seed cache for mock_ctfd_server origin, then update ctf_url to a different origin
    origin = canonical_event_origin(mock_ctfd_server.base_url)
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot([], solved_team_ids=set(), event_origin=origin, event_name="Mock")

    upd_token = update_workspace_setting("token", "ctfd_new_secret_token_9999", workspace_root=ws)
    assert upd_token.canonical_key == "ctf_token"
    assert upd_token.is_sensitive is True
    assert "ctfd_new_secret_token_9999" not in repr(upd_token)

    upd_url = update_workspace_setting("url", "https://new-event.example.com", workspace_root=ws)
    assert upd_url.cache_identity_mismatch is True
    assert len(upd_url.warnings) == 1

    with pytest.raises(APIError):
        async with CTFdAPIClient("http://127.0.0.1:1", "ctfd_synthetic_token", timeout=1, max_retries=0) as bad_api:
            await list_challenges_online(bad_api)


@pytest.mark.integration
async def test_delta_regression_guards(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = _make_ws(tmp_path, mock_ctfd_server, "ws_delta")
    chal_dir = add_challenge("web/delta", challenge_id=1, points=100, workspace_root=ws)["root"]

    # 1. resolve_pull_challenge_id accepts positive decimal string IDs and rejects invalid ones
    (chal_dir / ".challenge.json").write_text(json.dumps({"id": "42", "name": "StrID"}), encoding="utf-8")
    assert resolve_pull_challenge_id(None, cwd=chal_dir) == (42, "StrID")
    for bad_id in (True, "-1", "abc", 0):
        (chal_dir / ".challenge.json").write_text(json.dumps({"id": bad_id, "name": "Bad"}), encoding="utf-8")
        with pytest.raises(ValueError, match="Provide --id"):
            resolve_pull_challenge_id(None, cwd=chal_dir)

    # 2. pull_single_challenge honors budget.limits when download_limits is omitted and slices per-call failures
    dl_limits, shared_budget, _ = build_download_policies(max_file_mb=1, max_total_mb=10)
    mock_ctfd_server.challenge_overrides[50] = {
        "id": 50,
        "name": "ChunkedTooBig",
        "files": ["/files/chunked_big.bin"],
        "description": "",
    }
    mock_ctfd_server.queue_response(
        "GET",
        "/files/chunked_big.bin",
        200,
        chunks=[b"A" * (600 * 1024), b"B" * (600 * 1024)],
    )
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        res_big = await pull_single_challenge(
            api,
            challenge_id=50,
            dest_dir=tmp_path / "out_big",
            budget=shared_budget,
        )
    assert res_big.downloaded_files == ()
    assert len(res_big.failed_files) == 1

    # Reusing the same budget for a clean challenge should report 0 failed_files for this call
    mock_ctfd_server.challenge_overrides[51] = {
        "id": 51,
        "name": "Clean",
        "files": ["/files/clean.bin"],
        "description": "",
    }
    mock_ctfd_server.queue_response("GET", "/files/clean.bin", 200, raw_body=b"OK")
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_token") as api:
        res_clean = await pull_single_challenge(
            api,
            challenge_id=51,
            dest_dir=tmp_path / "out_clean",
            budget=shared_budget,
        )
    assert len(res_clean.downloaded_files) == 1
    assert res_clean.failed_files == ()
    assert len(shared_budget.failed_files) == 1

    # 3. persist_local_submission_result rejects TOCTOU challenge ID mismatch under lock
    (chal_dir / ".challenge.json").write_text(
        json.dumps({"id": 2, "name": "Other", "solved": False, "flag": None}),
        encoding="utf-8",
    )
    from ctfshitcli.models import FlagSubmissionResult

    fake_sub = FlagSubmissionResult(
        challenge_id=1,
        challenge_name="Delta",
        flag="flag{x}",
        success=True,
        correct=True,
        message="Correct",
        outcome=SubmissionOutcome.CORRECT,
        remote_response_received=True,
    )
    hist_ok, meta_ok, warns = persist_local_submission_result(
        challenge_dir=chal_dir,
        challenge_id=1,
        flag="flag{x}",
        submission=fake_sub,
    )
    assert hist_ok is False
    assert meta_ok is False
    assert len(warns) == 2
    assert json.loads((chal_dir / ".challenge.json").read_text(encoding="utf-8"))["solved"] is False

    # 4. update_workspace_setting surfaces post-write inspect_cache OSError as warning
    monkeypatch.setattr(
        "ctfshitcli.services.configuration.inspect_cache",
        lambda *a, **kw: (_ for _ in ()).throw(OSError("cache unreadable")),
    )
    cfg_res = update_workspace_setting("url", "https://warn-only.example.com", workspace_root=ws)
    assert cfg_res.canonical_key == "ctf_url"
    assert any("Could not inspect offline cache" in w for w in cfg_res.warnings)
