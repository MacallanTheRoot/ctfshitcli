"""CLI regression tests for repeated `ctf add` and `ctf pull --all` metadata preservation (T3.3 / DEF-007)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.workspace_manager import CHALLENGE_META_FILENAME, init_workspace, update_challenge_meta
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.cli
def test_cli_repeated_add_preserves_solved_state_and_flag(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)

    res1 = cli_runner.invoke(cli, ["add", "web/cli-persist", "--id", "55", "--points", "100"])
    assert res1.exit_code == 0

    chal_dir = temp_workspace / "web" / "cli-persist"
    update_challenge_meta(chal_dir, solved=True, flag="flag{cli_persist}", custom_key="keep")

    res2 = cli_runner.invoke(cli, ["add", "web/cli-persist", "--id", "55", "--points", "250"])
    assert res2.exit_code == 0

    meta = json.loads((chal_dir / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    assert meta["solved"] is True
    assert meta["flag"] == "flag{cli_persist}"
    assert meta["points"] == 250
    assert meta["custom_key"] == "keep"


@pytest.mark.cli
@pytest.mark.integration
async def test_cli_repeated_pull_all_preserves_solved_challenge_metadata(
    cli_runner: CliRunner,
    tmp_path: Path,
    mock_ctfd_server: MockCTFdServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "pull_ws"
    ws.mkdir()
    init_workspace(ws, mock_ctfd_server.base_url, "ctfd_synthetic_pull", "Pull Event")

    mock_ctfd_server.queue_response(
        "GET",
        "/api/v1/challenges",
        200,
        payload={
            "success": True,
            "data": [{"id": 1, "name": "Alpha", "category": "web", "value": 100, "solved_by_me": False}],
        },
    )
    mock_ctfd_server.queue_response(
        "GET",
        "/api/v1/challenges/1",
        200,
        payload={
            "success": True,
            "data": {"id": 1, "name": "Alpha", "category": "web", "value": 100, "description": "desc", "files": []},
        },
    )

    monkeypatch.chdir(ws)
    res1 = await asyncio.to_thread(cli_runner.invoke, cli, ["pull", "--all"])
    assert res1.exit_code == 0

    chal_dir = ws / "web" / "alpha"
    update_challenge_meta(chal_dir, solved=True, flag="flag{alpha_solved}", custom_field="preserved")

    # Second pull --all with updated points must preserve solved=True, flag, and custom_field
    mock_ctfd_server.queue_response(
        "GET",
        "/api/v1/challenges",
        200,
        payload={
            "success": True,
            "data": [{"id": 1, "name": "Alpha", "category": "web", "value": 150, "solved_by_me": True}],
        },
    )
    mock_ctfd_server.queue_response(
        "GET",
        "/api/v1/challenges/1",
        200,
        payload={
            "success": True,
            "data": {"id": 1, "name": "Alpha", "category": "web", "value": 150, "description": "desc", "files": []},
        },
    )
    res2 = await asyncio.to_thread(cli_runner.invoke, cli, ["pull", "--all"])
    assert res2.exit_code == 0

    meta = json.loads((chal_dir / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    assert meta["id"] == 1
    assert meta["points"] == 150
    assert meta["solved"] is True
    assert meta["flag"] == "flag{alpha_solved}"
    assert meta["custom_field"] == "preserved"
