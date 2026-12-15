"""CLI tests for offline challenge search, filtering, and read-only execution (T6.4)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.workspace_manager import init_workspace
from tests.fixtures.helpers import strip_ansi

REPO_SRC = str(Path(__file__).resolve().parents[2] / "src")


def _subproc_env() -> dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([REPO_SRC, existing]) if existing else REPO_SRC
    env["LC_ALL"] = "C.UTF-8"
    return env


def _make_cached_ws(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    init_workspace(ws, "https://ctf.example.com", "ctfd_CANARY_TOK_9911", "DemoCTF")
    origin = canonical_event_origin("https://ctf.example.com")
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [
                {"id": 1, "name": "Alpha SQLi", "category": "web", "value": 100, "solved_by_me": True},
                {"id": 2, "name": "Beta SQLi", "category": "web", "value": 250, "solved_by_me": False},
                {"id": 3, "name": "Gamma RSA", "category": "crypto", "value": 300, "solved_by_me": False},
            ],
            solved_team_ids={1},
            event_origin=origin,
            event_name="DemoCTF",
        )


@pytest.mark.cli
def test_cli_list_offline_search_and_state_filters(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ctf list --offline supports --search, --solved, --unsolved, --category, --flat without log writes."""
    ws = tmp_path / "ws"
    _make_cached_ws(ws)
    monkeypatch.chdir(ws)

    # Combined --category + --search + --unsolved + --flat
    res = cli_runner.invoke(
        cli,
        ["list", "--offline", "--category", "web", "--search", "sqli", "--unsolved", "--flat"],
    )
    assert res.exit_code == 0
    out = strip_ansi(res.output)
    assert "Beta SQLi" in out
    assert "Alpha SQLi" not in out
    assert "Gamma RSA" not in out
    assert "showing 1 of 3 cached" in out
    assert "0/1 solved" in out
    assert "0/250 pts" in out
    assert not (ws / "ctf_client.log").exists()

    # --solved filter
    res_solved = cli_runner.invoke(cli, ["list", "--offline", "--solved"])
    assert res_solved.exit_code == 0
    out_solved = strip_ansi(res_solved.output)
    assert "Alpha SQLi" in out_solved
    assert "Beta SQLi" not in out_solved
    assert "showing 1 of 3 cached" in out_solved

    # No matches — [web] is escaped once by render_info (no double-escaping as \[web])
    res_none = cli_runner.invoke(cli, ["list", "--offline", "--category", "web", "--search", "does-not-exist"])
    assert res_none.exit_code == 0
    out_none = strip_ansi(res_none.output)
    assert "No Challenges Found" in out_none
    assert "in [web]" in out_none
    assert "\\[web]" not in out_none


@pytest.mark.cli
def test_cli_list_offline_filter_validation_and_readonly_dir(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Online search/state flags, conflicting flags, and invalid search strings fail with exit 2."""
    ws = tmp_path / "ws"
    _make_cached_ws(ws)
    monkeypatch.chdir(ws)

    for bad_args in (
        ["list", "--search", "sqli"],
        ["list", "--solved"],
        ["list", "--unsolved"],
        ["list", "--offline", "--solved", "--unsolved"],
        ["list", "--offline", "--search", "   "],
        ["list", "--offline", "--search", "bad\x1bquery"],
    ):
        res = cli_runner.invoke(cli, bad_args)
        assert res.exit_code == 2, f"Expected exit 2 for {bad_args}, got {res.exit_code}: {res.output}"

    # Read-only CWD works in subprocess without creating ctf_client.log
    ro_ws = tmp_path / "ro_ws"
    _make_cached_ws(ro_ws)
    ro_sub = ro_ws / "ro_sub"
    ro_sub.mkdir()
    os.chmod(ro_sub, 0o555)
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "ctfshitcli", "list", "--offline", "--search", "sqli"],
            cwd=str(ro_sub),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        assert proc.returncode == 0, proc.stderr
        assert "Beta SQLi" in strip_ansi(proc.stdout)
        assert not (ro_sub / "ctf_client.log").exists()
        assert not (ro_ws / "ctf_client.log").exists()
    finally:
        os.chmod(ro_sub, 0o755)
