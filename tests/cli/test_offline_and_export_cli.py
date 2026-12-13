"""CLI characterization tests for offline list, submissions, export, script, and sync."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.offline_cache import OfflineCache
from ctfshitcli.workspace_manager import add_challenge, update_challenge_meta
from tests.fixtures.helpers import strip_ansi


@pytest.mark.cli
def test_cli_list_offline_missing_and_populated(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)

    res_missing = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_missing.exit_code == 1
    assert "No Cache" in strip_ansi(res_missing.output)

    with OfflineCache(temp_workspace) as cache:
        cache.upsert_challenges(
            [
                {
                    "id": 1,
                    "name": "Web One",
                    "category": "web",
                    "value": 100,
                    "description": "",
                    "files": [],
                    "solved_by_me": True,
                },
                {
                    "id": 2,
                    "name": "Crypto Two",
                    "category": "crypto",
                    "value": 250,
                    "description": "",
                    "files": [],
                    "solved_by_me": False,
                },
            ]
        )

    res_flat = cli_runner.invoke(cli, ["list", "--offline", "--flat"])
    assert res_flat.exit_code == 0
    out = strip_ansi(res_flat.output)
    assert "Web One" in out
    assert "Crypto Two" in out
    assert "1/2 solved" in out
    assert "100/350 pts" in out

    res_cat = cli_runner.invoke(cli, ["list", "--offline", "--flat", "--category", "crypto"])
    assert res_cat.exit_code == 0
    out_cat = strip_ansi(res_cat.output)
    assert "Crypto Two" in out_cat
    assert "Web One" not in out_cat

    res_empty_cat = cli_runner.invoke(cli, ["list", "--offline", "--category", "rev"])
    assert res_empty_cat.exit_code == 0
    assert "No Challenges Found" in strip_ansi(res_empty_cat.output)


@pytest.mark.cli
def test_cli_submissions_empty_and_missing_id(
    cli_runner: CliRunner,
    temp_workspace: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)
    res_none = cli_runner.invoke(cli, ["submissions", "--id", "999"])
    assert res_none.exit_code == 0
    assert "No Submissions" in strip_ansi(res_none.output)

    res_noid = cli_runner.invoke(cli, ["submissions"])
    assert res_noid.exit_code == 1

    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.chdir(outside)
    res_no_ws = cli_runner.invoke(cli, ["submissions", "--id", "1"])
    assert res_no_ws.exit_code == 1


@pytest.mark.cli
def test_cli_export_writeups(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)

    # No solved challenges -> exits 1
    res_empty = cli_runner.invoke(cli, ["export", "writeups"])
    assert res_empty.exit_code == 1

    cdir = add_challenge("web/xss", challenge_id=10, points=150, workspace_root=temp_workspace)["root"]
    (cdir / "README.md").write_text("XSS writeup content.", encoding="utf-8")
    update_challenge_meta(cdir, solved=True, flag="flag{xss}")

    out_path = temp_workspace / "exports" / "writeups.md"
    res_ok = cli_runner.invoke(cli, ["export", "writeups", "--out", str(out_path)])
    assert res_ok.exit_code == 0
    assert out_path.is_file()
    assert "XSS writeup content." in out_path.read_text(encoding="utf-8")


@pytest.mark.cli
def test_cli_script_list_and_generate(
    cli_runner: CliRunner,
    tmp_path: Path,
) -> None:
    res_list = cli_runner.invoke(cli, ["script", "list"])
    assert res_list.exit_code == 0
    out_list = strip_ansi(res_list.output)
    assert "rsa_basic" in out_list
    assert "base_converter" in out_list

    out_dir = tmp_path / "scripts"
    res_gen = cli_runner.invoke(cli, ["script", "generate", "base_converter", "--out", str(out_dir)])
    assert res_gen.exit_code == 0
    assert (out_dir / "base_converter.py").is_file()


@pytest.mark.cli
def test_cli_sync_without_offline_exits_one(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)
    res = cli_runner.invoke(cli, ["sync"])
    assert res.exit_code == 1
    assert "Missing Option" in strip_ansi(res.output)
