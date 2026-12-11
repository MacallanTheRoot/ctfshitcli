"""
Strict expected-failure characterization tests for confirmed baseline functional defects.

Each test uses @pytest.mark.xfail(strict=True, raises=...) with:
- Stable Finding ID (DEF-001 .. DEF-008)
- Specific reason and intended correct behavior
- Target remediation phase (Phase 3)
- Explicit removal criterion (remove xfail marker once fixed in Phase 3)

Security vulnerabilities are tracked privately in SECURITY_AUDIT.md as deferred
Phase 2 regression specifications rather than public exploit reproductions.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from click.testing import CliRunner

from main import cli
from src.api_client import APIError, CTFdAPIClient
from src.config_manager import resolve_config
from src.offline_cache import OfflineCache
from src.submission_history import log_attempt
from src.watch_daemon import FlagFileHandler
from src.workspace_manager import add_challenge, update_challenge_meta
from tests.fixtures.helpers import strip_ansi
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.known_defect
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "DEF-001: watch_daemon._submit_async unpacks submit_flag() dict as a 2-tuple "
        "('success', 'data') instead of reading response['data']['status'/'message']. "
        "Intended: mark .challenge.json solved=True and log result='correct'. "
        "Remediation: Phase 3. Removal: unmark xfail when watch_daemon parses CTFd dict."
    ),
)
async def test_def001_watch_daemon_parses_submit_flag_dict(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal_dir = add_challenge("web/watch-chal", challenge_id=1, points=100, workspace_root=temp_workspace)["root"]
    flag_file = chal_dir / "flag.txt"
    flag_file.write_text("flag{watch_ok}", encoding="utf-8")

    monkeypatch.chdir(temp_workspace)
    cfg = resolve_config()
    mock_api = MagicMock()
    mock_api.submit_flag = AsyncMock(
        return_value={"success": True, "data": {"status": "correct", "message": "Correct"}}
    )

    handler = FlagFileHandler(loop=asyncio.get_running_loop(), api_client=mock_api, config=cfg)
    await handler._submit_async(flag_file, "flag{watch_ok}")

    meta = json.loads((chal_dir / ".challenge.json").read_text(encoding="utf-8"))
    assert meta["solved"] is True


@pytest.mark.known_defect
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "DEF-002: ui_renderer.render_challenges_by_category shadows loop condition with outer "
        "integer `solved`, rendering unsolved challenges as solved. "
        "Intended: unsolved challenge renders 'Çözülmedi'. "
        "Remediation: Phase 3. Removal: unmark xfail when ui_renderer checks ch.get('solved_by_me')."
    ),
)
def test_def002_grouped_list_distinguishes_unsolved_challenges(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)
    with OfflineCache(temp_workspace) as cache:
        cache.upsert_challenges(
            [
                {"id": 1, "name": "SolvedOne", "category": "web", "value": 100, "solved_by_me": True},
                {"id": 2, "name": "UnsolvedTwo", "category": "web", "value": 200, "solved_by_me": False},
            ]
        )

    res = cli_runner.invoke(cli, ["list", "--offline"])
    assert res.exit_code == 0
    out = strip_ansi(res.output)
    assert "Çözülmedi" in out


@pytest.mark.known_defect
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "DEF-003: ui_renderer.render_submission_history expects time/status/correct keys while "
        "submission_history.log_attempt writes submitted_at/result. "
        "Intended: display timestamp and 'Correct' status without 'Unknown'. "
        "Remediation: Phase 3. Removal: unmark xfail when schema/renderer are unified."
    ),
)
def test_def003_submissions_cli_renders_logged_attempt_fields(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal_dir = add_challenge("web/sub-chal", challenge_id=5, points=100, workspace_root=temp_workspace)["root"]
    log_attempt(chal_dir, 5, "sub-chal", "flag{ok}", "correct", "Correct", source="submit")

    monkeypatch.chdir(temp_workspace)
    res = cli_runner.invoke(cli, ["submissions", "--id", "5"])
    assert res.exit_code == 0
    out = strip_ansi(res.output)
    assert "Unknown" not in out
    assert "Correct" in out


@pytest.mark.known_defect
@pytest.mark.xfail(
    strict=True,
    raises=AttributeError,
    reason=(
        "DEF-004: CTFdAPIClient(..., max_retries=0)._request runs range(0) and returns None. "
        "Intended: execute 1 initial attempt even when max_retries=0. "
        "Remediation: Phase 3. Removal: unmark xfail when retry loop executes 1 + max_retries attempts."
    ),
)
async def test_def004_api_client_max_retries_zero_executes_initial_request(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_dummy", max_retries=0) as client:
        challenges = await client.get_challenges()
    assert isinstance(challenges, list)


@pytest.mark.known_defect
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "DEF-005: cmd_script_generate returns 1 from Click callback instead of raising sys.exit(1), "
        "causing Click to exit 0 on unknown script names. "
        "Intended: exit non-zero (1) on unknown script. "
        "Remediation: Phase 3. Removal: unmark xfail when cmd_script_generate exits non-zero."
    ),
)
def test_def005_script_generate_unknown_exits_nonzero(cli_runner: CliRunner) -> None:
    res = cli_runner.invoke(cli, ["script", "generate", "nonexistent_script_name"])
    assert res.exit_code != 0


@pytest.mark.known_defect
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "DEF-006: Invoking root `ctf` with no subcommand prints the banner twice "
        "(once in cli() and once inside CSCGroup.get_help()). "
        "Intended: print banner exactly once. "
        "Remediation: Phase 3. Removal: unmark xfail when duplicate banner call is removed."
    ),
)
def test_def006_root_no_args_prints_single_banner(cli_runner: CliRunner) -> None:
    res = cli_runner.invoke(cli, [])
    assert res.exit_code == 0
    assert strip_ansi(res.output).count("CSC - CtfShitCli") == 1


@pytest.mark.known_defect
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "DEF-007: add_challenge overwrites .challenge.json unconditionally, resetting solved=True "
        "and flag on re-scaffold (e.g. during ctf pull --all). "
        "Intended: preserve existing solved=True and flag when metadata already exists. "
        "Remediation: Phase 3. Removal: unmark xfail when add_challenge merges existing metadata."
    ),
)
def test_def007_add_challenge_preserves_existing_solved_state(temp_workspace: Path) -> None:
    chal_dir = add_challenge("web/persist", challenge_id=9, points=100, workspace_root=temp_workspace)["root"]
    update_challenge_meta(chal_dir, solved=True, flag="flag{keep_me}")

    add_challenge("web/persist", challenge_id=9, points=100, workspace_root=temp_workspace)
    meta = json.loads((chal_dir / ".challenge.json").read_text(encoding="utf-8"))
    assert meta["solved"] is True
    assert meta["flag"] == "flag{keep_me}"


@pytest.mark.known_defect
@pytest.mark.integration
@pytest.mark.xfail(
    strict=True,
    raises=AttributeError,
    reason=(
        "DEF-008: CTFdAPIClient._request returns None when HTTP 200 has an empty JSON body, "
        "causing get_challenges() to raise unhandled AttributeError on None.get(). "
        "Intended: handle empty/non-dict JSON responses safely (return [] or raise APIError). "
        "Remediation: Phase 3 (T3.5). Removal: unmark xfail once empty/non-dict JSON is handled."
    ),
)
async def test_def008_empty_body_response_is_handled_safely(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 200, body="", content_type="application/json")
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=1) as client:
        try:
            result = await client.get_challenges()
            assert isinstance(result, list)
        except APIError:
            pass
