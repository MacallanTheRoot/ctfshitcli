"""CLI tests for T3.7 configuration validation, event identity parity, and recovery output."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.workspace_manager import WORKSPACE_CONFIG_FILENAME
from tests.fixtures.helpers import strip_ansi
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.fixture
def threaded_mock_ctfd() -> Iterator[MockCTFdServer]:
    server = MockCTFdServer()
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def _run() -> None:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(server.start())
        ready.set()
        loop.run_forever()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    ready.wait(timeout=5)
    try:
        yield server
    finally:
        asyncio.run_coroutine_threadsafe(server.stop(), loop).result(timeout=5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=5)
        loop.close()


@pytest.mark.cli
def test_cli_offline_list_missing_explicit_env_and_blank_url_and_json_null(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": "https://event-a.example", "ctf_name": "EventA"}),
        encoding="utf-8",
    )
    origin_a = canonical_event_origin("https://event-a.example")
    with OfflineCache(ws, expected_origin=origin_a) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "ChalA", "category": "web", "value": 100, "solved_by_me": False}],
            event_origin=origin_a,
        )

    monkeypatch.chdir(ws)
    monkeypatch.setenv("CTF_URL", "https://event-a.example")

    # 1. Missing explicit --env must fail (never fall back to exported CTF_URL)
    res_missing = cli_runner.invoke(cli, ["--env", str(tmp_path / "missing.env"), "list", "--offline"])
    assert res_missing.exit_code == 1
    assert "Configuration Error" in strip_ansi(res_missing.output)

    # 2. Explicit --env with blank CTF_URL= must fail
    blank_env = tmp_path / "blank.env"
    blank_env.write_text("CTF_URL=\n", encoding="utf-8")
    res_blank = cli_runner.invoke(cli, ["--env", str(blank_env), "list", "--offline"])
    assert res_blank.exit_code == 1
    assert "Configuration Error" in strip_ansi(res_blank.output)

    # 3. Workspace .ctf_config.json containing literal JSON null must fail
    (ws / ".ctf_config.json").write_text("null", encoding="utf-8")
    res_null = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_null.exit_code == 1
    assert "Configuration Error" in strip_ansi(res_null.output)


@pytest.mark.cli
@pytest.mark.integration
def test_cli_sync_and_list_event_parity_and_rejected_config_zero_requests(
    cli_runner: CliRunner,
    threaded_mock_ctfd: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_server = threaded_mock_ctfd
    ws = tmp_path / "ws_parity"
    ws.mkdir()
    (ws / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": mock_server.base_url, "ctf_token": "ctfd_tok", "ctf_name": "EventA"}),
        encoding="utf-8",
    )
    monkeypatch.chdir(ws)

    # Sync with Event A, then verify credential-free offline list matches
    res_sync = cli_runner.invoke(cli, ["sync", "--offline"])
    assert res_sync.exit_code == 0

    (ws / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": mock_server.base_url, "ctf_name": "EventA"}),
        encoding="utf-8",
    )
    req_before = len(mock_server.requests)
    res_list = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_list.exit_code == 0
    assert len(mock_server.requests) == req_before

    # Rejected workspace config with .env pointing to mock_server must make ZERO HTTP requests
    (ws / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": mock_server.base_url, "ctf_token": "ctfd_tok", "max_retries": 99}),
        encoding="utf-8",
    )
    (ws / ".env").write_text(f"CTF_URL={mock_server.base_url}\nCTF_TOKEN=ctfd_env\n", encoding="utf-8")
    res_bad = cli_runner.invoke(cli, ["list"])
    assert res_bad.exit_code == 1
    assert len(mock_server.requests) == req_before


@pytest.mark.cli
@pytest.mark.integration
def test_cli_set_preserves_bytes_on_failure_warns_on_cache_mismatch_and_config_recovery_no_markup(
    cli_runner: CliRunner,
    threaded_mock_ctfd: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_server = threaded_mock_ctfd
    ws = tmp_path / "ws_set"
    ws.mkdir()
    cfg_path = ws / WORKSPACE_CONFIG_FILENAME
    secret = "ctfd_secret_canary_999"
    cfg_path.write_text(
        json.dumps({"ctf_url": mock_server.base_url, "ctf_token": secret, "ctf_name": "SetTest"}),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(cfg_path, 0o600)
    before_bytes = cfg_path.read_bytes()

    monkeypatch.chdir(ws)

    # 1. Invalid `ctf set` values fail before writing and preserve original bytes
    for args in (
        ["set", "timeout", "999"],
        ["set", "url", "not-a-url"],
        ["set", "flag_format", "BAD"],
        ["set", "discord", "http://evil.example/hook"],
    ):
        res = cli_runner.invoke(cli, args)
        assert res.exit_code == 1
        assert cfg_path.read_bytes() == before_bytes

    if os.name == "posix":
        assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600

    # 2. Invalid token recovery instructions in `ctf config` contain no raw Rich markup tags
    mock_server.queue_response("GET", "/api/v1/users/me", 401, {"message": "Unauthorized"})
    res_cfg = cli_runner.invoke(cli, ["config"])
    assert res_cfg.exit_code == 1
    out_cfg = strip_ansi(res_cfg.output)
    assert "[dim]" not in out_cfg
    assert "[bold cyan]" not in out_cfg
    assert "ctf set token --prompt" in out_cfg
    assert secret not in out_cfg

    # 3. Changing `ctf_url` warns if existing cache belongs to a different origin
    origin_a = canonical_event_origin(mock_server.base_url)
    with OfflineCache(ws, expected_origin=origin_a) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "C1", "category": "web", "value": 100, "solved_by_me": False}],
            event_origin=origin_a,
        )
    res_url = cli_runner.invoke(cli, ["set", "url", "https://other-event.example"])
    assert res_url.exit_code == 0
    assert "Offline Cache Mismatch" in strip_ansi(res_url.output)
