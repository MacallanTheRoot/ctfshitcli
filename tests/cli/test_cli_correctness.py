"""CLI correctness tests for DEF-005, DEF-006, bulk exit codes, and terminal whitespace safety."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli import hint_manager, submission_history, ui_renderer
from ctfshitcli.cli import cli
from ctfshitcli.submission_outcomes import (
    EXIT_AMBIGUOUS,
    EXIT_API_ERROR,
    EXIT_NOT_ACCEPTED,
    EXIT_OK,
    EXIT_RATE_LIMITED_OR_PAUSED,
    bulk_exit_code,
)
from ctfshitcli.workspace_manager import init_workspace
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
def test_def006_single_banner_across_root_and_help_invocations(cli_runner: CliRunner) -> None:
    for args in ([], ["--help"], ["-h"]):
        res = cli_runner.invoke(cli, args)
        assert res.exit_code == 0
        out = strip_ansi(res.output)
        assert out.count("CSC - CtfShitCli") == 1
        assert "Usage:" in out
        assert "init" in out and "submit" in out

    sub_res = cli_runner.invoke(cli, ["submit", "--help"])
    assert sub_res.exit_code == 0
    assert "Usage:" in strip_ansi(sub_res.output)


@pytest.mark.cli
@pytest.mark.integration
def test_bulk_exit_code_all_incorrect_vs_mixed_and_cli_process(
    cli_runner: CliRunner,
    threaded_mock_ctfd: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert bulk_exit_code({"incorrect": 2, "correct": 0, "already_solved": 0}) == EXIT_NOT_ACCEPTED
    assert bulk_exit_code({"incorrect": 1, "correct": 1, "already_solved": 0}) == EXIT_OK
    assert bulk_exit_code({"incorrect": 1, "correct": 0, "already_solved": 1}) == EXIT_OK
    assert bulk_exit_code({"incorrect": 1, "ratelimited": 1}) == EXIT_RATE_LIMITED_OR_PAUSED
    assert bulk_exit_code({"incorrect": 1, "errors": 1}) == EXIT_API_ERROR
    assert bulk_exit_code({"incorrect": 1, "ambiguous": 1}) == EXIT_AMBIGUOUS

    ws = tmp_path / "ws_bulk"
    ws.mkdir()
    init_workspace(ws, threaded_mock_ctfd.base_url, "ctfd_tok", "BulkTest")
    monkeypatch.chdir(ws)

    inc_csv = ws / "all_wrong.csv"
    inc_csv.write_text("challenge_id,flag\n1,flag{wrong}\n2,flag{wrong}\n", encoding="utf-8")
    res = cli_runner.invoke(cli, ["bulk", str(inc_csv), "--no-jitter"])
    assert res.exit_code == EXIT_NOT_ACCEPTED


@pytest.mark.cli
def test_terminal_multiline_whitespace_preserved_and_controls_stripped() -> None:
    # 1. Unlocked hint preserves \n and \t while escaping Rich markup and stripping BEL/ANSI/OSC8
    with ui_renderer.console.capture() as cap_hint:
        hint_manager.render_hint_unlocked(
            {
                "id": 7,
                "cost": 10,
                "content": "print(1)\n\tprint(2)\n\x07\x1b[31m\x1b]8;;https://evil\x1b\\[bold red]INJECT[/bold red]",
            }
        )
    raw_hint = cap_hint.get()
    plain_hint = strip_ansi(raw_hint)
    assert "\x07" not in raw_hint
    assert "\x1b]8;" not in raw_hint
    hint_lines = plain_hint.splitlines()
    idx_p1 = next(i for i, line in enumerate(hint_lines) if "print(1)" in line)
    idx_p2 = next(i for i, line in enumerate(hint_lines) if "print(2)" in line)
    assert idx_p1 < idx_p2
    assert "print(1)print(2)" not in plain_hint
    assert "[bold red]INJECT[/bold red]" in plain_hint

    # 2. Empty submission history preserves newline between sentences
    with ui_renderer.console.capture() as cap_hist:
        submission_history.render_submission_history([], challenge_id=3)
    plain_hist = strip_ansi(cap_hist.get())
    hist_lines = plain_hist.splitlines()
    idx_h1 = next(i for i, line in enumerate(hist_lines) if "challenge #3." in line)
    idx_h2 = next(i for i, line in enumerate(hist_lines) if "Submissions are logged" in line)
    assert idx_h1 < idx_h2
