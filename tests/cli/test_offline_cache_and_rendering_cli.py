"""CLI and rendering tests for offline cache, zero-network offline list, sync, and DEF-002 parity."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli import ui_renderer
from ctfshitcli.cli import cli
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin, get_cache_path
from tests.fixtures.helpers import strip_ansi
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.cli
def test_offline_list_works_without_credentials_or_network_and_handles_states(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws_nocreds"
    ws.mkdir()
    # Minimal .ctf_config.json WITHOUT ctf_token (invalid for online commands, valid for offline)
    (ws / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": "https://ctf.example.com", "ctf_name": "OfflineCTF"}),
        encoding="utf-8",
    )
    monkeypatch.chdir(ws)

    # 1. Missing cache -> exit 1 without touching network or creating ctf_cache.db
    res_missing = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_missing.exit_code == 1
    assert not get_cache_path(ws).exists()

    # 2. Valid empty snapshot -> exit 0
    origin = canonical_event_origin("https://ctf.example.com")
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot([], solved_team_ids=set(), event_origin=origin, event_name="OfflineCTF")
    res_empty = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_empty.exit_code == 0
    assert "No Challenges Found" in strip_ansi(res_empty.output)

    # 3. Populated mixed solved/team/unsolved -> exit 0, zero network
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [
                {"id": 1, "name": "SolvedChal", "category": "web", "value": 100, "solved_by_me": True},
                {"id": 2, "name": "TeamChal", "category": "web", "value": 200, "solved_by_me": False},
                {"id": 3, "name": "UnsolvedChal", "category": "web", "value": 300, "solved_by_me": False},
            ],
            solved_team_ids={2},
            event_origin=origin,
            event_name="OfflineCTF",
        )

    res_grouped = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_grouped.exit_code == 0
    out_g = strip_ansi(res_grouped.output)
    assert "Solved" in out_g
    assert "Team Solved" in out_g
    assert "Unsolved" in out_g
    assert "1/3 solved" in out_g
    assert "100/600 pts" in out_g

    res_grouped_tr = cli_runner.invoke(cli, ["--lang", "tr", "list", "--offline"])
    assert res_grouped_tr.exit_code == 0
    out_g_tr = strip_ansi(res_grouped_tr.output)
    assert "Siz Çözdünüz" in out_g_tr
    assert "Takım Çözdü" in out_g_tr
    assert "Çözülmedi" in out_g_tr

    # 4. Event identity mismatch -> exit 1
    (ws / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": "https://other-ctf.example.com", "ctf_name": "Other"}),
        encoding="utf-8",
    )
    res_mismatch = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_mismatch.exit_code == 1
    assert "Offline Cache Error" in strip_ansi(res_mismatch.output)


@pytest.mark.cli
def test_flat_and_grouped_renderers_agree_on_mixed_solved_states() -> None:
    challenges = [
        {"id": 1, "name": "Personal", "category": "crypto", "value": 100, "files": [], "solved_by_me": True, "solved_by_team": False},
        {"id": 2, "name": "TeamOnly", "category": "crypto", "value": 200, "files": [], "solved_by_me": False, "solved_by_team": True},
        {"id": 3, "name": "OpenChal", "category": "crypto", "value": 300, "files": [], "solved_by_me": False, "solved_by_team": False},
    ]

    with ui_renderer.console.capture() as cap_flat:
        ui_renderer.render_challenges_table(challenges)
    flat_out = strip_ansi(cap_flat.get())

    with ui_renderer.console.capture() as cap_grp:
        ui_renderer.render_challenges_by_category(challenges)
    grp_out = strip_ansi(cap_grp.get())

    for output in (flat_out, grp_out):
        assert output.count("Solved") >= 1
        assert output.count("Team Solved") == 1
        assert output.count("Unsolved") == 1

    from ctfshitcli.i18n import language_context

    with language_context("tr"):
        with ui_renderer.console.capture() as cap_flat_tr:
            ui_renderer.render_challenges_table(challenges)
        with ui_renderer.console.capture() as cap_grp_tr:
            ui_renderer.render_challenges_by_category(challenges)

    for output_tr in (strip_ansi(cap_flat_tr.get()), strip_ansi(cap_grp_tr.get())):
        assert output_tr.count("Siz Çözdünüz") == 1
        assert output_tr.count("Takım Çözdü") == 1
        assert output_tr.count("Çözülmedi") == 1


@pytest.fixture
def threaded_mock_ctfd() -> Iterator[MockCTFdServer]:
    """Run MockCTFdServer on a background thread loop so synchronous CliRunner can call it."""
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
        stop_fut = asyncio.run_coroutine_threadsafe(server.stop(), loop)
        stop_fut.result(timeout=5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=5)
        loop.close()


@pytest.mark.integration
def test_cli_sync_and_offline_list_roundtrip_and_sync_failure_preserves_cache(
    cli_runner: CliRunner,
    threaded_mock_ctfd: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_ctfd_server = threaded_mock_ctfd
    ws = tmp_path / "sync_ws"
    ws.mkdir()
    (ws / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": mock_ctfd_server.base_url, "ctf_token": "ctfd_synthetic", "ctf_name": "SyncTest"}),
        encoding="utf-8",
    )
    monkeypatch.chdir(ws)

    res_sync = cli_runner.invoke(cli, ["sync", "--offline"])
    assert res_sync.exit_code == 0
    assert "Sync Complete" in strip_ansi(res_sync.output)

    req_count_after_sync = len(mock_ctfd_server.requests)
    res_list = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_list.exit_code == 0
    assert "Easy SQLi" in strip_ansi(res_list.output)
    assert len(mock_ctfd_server.requests) == req_count_after_sync  # Zero HTTP requests in --offline

    # Locked DB during sync reports failure (never false "Sync Complete")
    locker = sqlite3.connect(get_cache_path(ws), isolation_level=None)
    locker.execute("BEGIN EXCLUSIVE;")
    try:
        monkeypatch.setattr("ctfshitcli.offline_cache.CacheLimits.busy_timeout_ms", 20)
        res_locked = cli_runner.invoke(cli, ["sync", "--offline"])
        assert res_locked.exit_code == 1
        assert "Sync Failed" in strip_ansi(res_locked.output)
        assert "Sync Complete" not in strip_ansi(res_locked.output)
    finally:
        locker.execute("ROLLBACK;")
        locker.close()


@pytest.mark.cli
def test_offline_list_resolves_env_fallback_and_exported_ctf_url_without_token(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "env_fallback_ws"
    ws.mkdir()
    # Workspace config has NO ctf_url, while .env selects event B
    (ws / ".ctf_config.json").write_text(json.dumps({"ctf_name": "EmptyURL"}), encoding="utf-8")
    (ws / ".env").write_text("CTF_URL=https://event-b.example\n", encoding="utf-8")

    origin_a = canonical_event_origin("https://event-a.example")
    with OfflineCache(ws, expected_origin=origin_a) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "ChalA", "category": "web", "value": 100, "solved_by_me": False}],
            event_origin=origin_a,
        )

    monkeypatch.chdir(ws)
    # 1. .env fallback resolves event B -> mismatch error against event A cache
    res_env_fallback = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_env_fallback.exit_code == 1
    assert "Offline Cache Error" in strip_ansi(res_env_fallback.output)

    # 2. Explicit --env file without CTF_URL falls back to exported CTF_URL
    empty_env = tmp_path / "empty.env"
    empty_env.write_text("# no CTF_URL here\n", encoding="utf-8")
    monkeypatch.setenv("CTF_URL", "https://event-b.example")
    res_exported = cli_runner.invoke(cli, ["--env", str(empty_env), "list", "--offline"])
    assert res_exported.exit_code == 1
    assert "Offline Cache Error" in strip_ansi(res_exported.output)

    # 3. Matching exported CTF_URL succeeds without CTF_TOKEN
    monkeypatch.setenv("CTF_URL", "https://event-a.example")
    res_match = cli_runner.invoke(cli, ["--env", str(empty_env), "list", "--offline"])
    assert res_match.exit_code == 0
    assert "ChalA" in strip_ansi(res_match.output)


def test_offline_list_malformed_url_handling(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Malformed workspace URL must fail closed with Configuration Error rather than
    silently falling back to a different event in .env or disabling identity checks (T3.7).
    """
    ws = tmp_path / "bad_url_ws"
    ws.mkdir()
    (ws / ".ctf_config.json").write_text(json.dumps({"ctf_url": "not-a-url"}), encoding="utf-8")
    (ws / ".env").write_text("CTF_URL=https://event-b.example\n", encoding="utf-8")

    origin_a = canonical_event_origin("https://event-a.example")
    with OfflineCache(ws, expected_origin=origin_a) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "ChalA", "category": "web", "value": 100, "solved_by_me": False}],
            event_origin=origin_a,
        )

    monkeypatch.delenv("CTF_URL", raising=False)
    monkeypatch.chdir(ws)

    # 1. Malformed workspace URL must NOT silently switch to .env Event B
    res_bad_ws = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_bad_ws.exit_code == 1
    assert "Configuration Error" in strip_ansi(res_bad_ws.output)

    # 2. Malformed workspace URL with no .env also reports Configuration Error
    (ws / ".env").unlink()
    res_bad_only = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_bad_only.exit_code == 1
    assert "Configuration Error" in strip_ansi(res_bad_only.output)


@pytest.mark.cli
def test_pull_all_failure_summary_escapes_markup_strips_osc_and_redacts_secrets(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bulk-pull failure summary must escape Rich markup, strip ANSI/OSC, and redact secrets."""
    from ctfshitcli.commands import challenges as challenges_cmd
    from ctfshitcli.models import BulkPullResult, ChallengePullFailure

    synthetic_token = "ctfd_0123456789abcdef0123456789abcdef"
    evil_name = "[bold red]InjectedName[/bold red]\x1b[31m\x1b]8;;https://example.invalid\x07link\x1b]8;;\x07"
    evil_error = f"[green]Boom[/green] {synthetic_token}\x1b[33m"

    async def fake_pull_all(*_args, **_kwargs) -> BulkPullResult:
        return BulkPullResult(
            total_challenges=1,
            scaffolded_count=0,
            challenges_with_files=0,
            failures=(
                ChallengePullFailure(
                    challenge_id=42,
                    challenge_name=evil_name,
                    error=evil_error,
                ),
            ),
        )

    class _DummyClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

    monkeypatch.chdir(temp_workspace)
    monkeypatch.setattr(challenges_cmd, "pull_all_challenges", fake_pull_all)
    monkeypatch.setattr(challenges_cmd.cli_context, "make_client", lambda _cfg: _DummyClient())

    with ui_renderer.console.capture() as cap:
        res = cli_runner.invoke(cli, ["pull", "--all"])

    assert res.exit_code == 1
    raw_captured = cap.get()
    plain = strip_ansi(raw_captured)
    assert "Errors:            1" in plain
    assert "#42" in plain
    assert "[bold red]InjectedName[/bold red]" in plain
    assert "[green]Boom[/green]" in plain
    assert "[REDACTED]" in plain
    assert synthetic_token not in raw_captured
    assert "\x07" not in raw_captured
    assert "https://example.invalid" in plain
    assert "\x1b]8;;" not in raw_captured
