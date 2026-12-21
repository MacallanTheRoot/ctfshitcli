"""CLI characterization tests for init, add, and set workspace commands."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from tests.fixtures.helpers import strip_ansi


@pytest.mark.cli
def test_cli_init_derives_slug_folder_and_guards_reinit(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parent = tmp_path / "events"
    parent.mkdir()
    monkeypatch.chdir(parent)

    res = cli_runner.invoke(
        cli,
        ["init", "https://ctf.example.invalid", "-t", "ctfd_dummy_token_123456", "--name", "PicoCTF 2025"],
    )
    assert res.exit_code == 0
    ws = parent / "picoctf-2025"
    assert (ws / ".ctf_config.json").is_file()
    assert (ws / "flags.csv").is_file()
    assert (ws / "notes").is_dir()
    assert "cd picoctf-2025" in strip_ansi(res.output)

    # Re-init without --force fails
    res_dup = cli_runner.invoke(
        cli,
        ["init", "https://ctf.example.invalid", "-t", "ctfd_dummy_token_123456", "--name", "PicoCTF 2025"],
    )
    assert res_dup.exit_code == 1

    # Re-init with --force succeeds
    res_force = cli_runner.invoke(
        cli,
        [
            "init",
            "https://ctf.example.invalid",
            "-t",
            "ctfd_dummy_token_new",
            "--name",
            "PicoCTF 2025",
            "--force",
        ],
    )
    assert res_force.exit_code == 0


@pytest.mark.cli
def test_cli_init_explicit_path(cli_runner: CliRunner, tmp_path: Path) -> None:
    target = tmp_path / "custom-ws"
    res = cli_runner.invoke(
        cli,
        ["init", "https://ctf.example.invalid", "-t", "ctfd_dummy_token", "--path", str(target)],
    )
    assert res.exit_code == 0
    assert (target / ".ctf_config.json").is_file()


@pytest.mark.cli
def test_cli_add_inside_and_outside_workspace(
    cli_runner: CliRunner,
    temp_workspace: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Outside workspace
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.chdir(outside)
    res_out = cli_runner.invoke(cli, ["add", "web/sqli"])
    assert res_out.exit_code == 1

    # Inside nested subdir of workspace
    nested = temp_workspace / "notes"
    monkeypatch.chdir(nested)
    res_ok = cli_runner.invoke(cli, ["add", "web/easy-sqli", "--id", "7", "--points", "200"])
    assert res_ok.exit_code == 0
    meta = json.loads((temp_workspace / "web" / "easy-sqli" / ".challenge.json").read_text(encoding="utf-8"))
    assert meta["id"] == 7
    challenge = temp_workspace / "web" / "easy-sqli"
    assert (challenge / "challenge.txt").is_file()
    assert not list(challenge.glob("*.py"))
    assert meta["points"] == 200

    # Invalid single-segment path
    res_bad = cli_runner.invoke(cli, ["add", "onlycategory"])
    assert res_bad.exit_code == 1


@pytest.mark.cli
def test_cli_set_updates_config_and_masks_token(
    cli_runner: CliRunner,
    temp_workspace: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)

    res_timeout = cli_runner.invoke(cli, ["set", "timeout", "45"])
    assert res_timeout.exit_code == 0
    cfg = json.loads((temp_workspace / ".ctf_config.json").read_text(encoding="utf-8"))
    assert cfg["api_timeout"] == 45

    res_tok = cli_runner.invoke(cli, ["set", "token", "ctfd_rotated_dummy_secret_9999"])
    assert res_tok.exit_code == 0
    out = strip_ansi(res_tok.output)
    assert "ctfd_rotated_dummy_secret_9999" not in out
    assert "ctfd_rotated" not in out
    assert "[REDACTED]" in out

    res_bad_key = cli_runner.invoke(cli, ["set", "bogus_key", "val"])
    assert res_bad_key.exit_code == 1
    assert "Alias" in strip_ansi(res_bad_key.output)

    res_bad_int = cli_runner.invoke(cli, ["set", "poll", "not-an-int"])
    assert res_bad_int.exit_code == 1

    outside = tmp_path / "no-ws"
    outside.mkdir()
    monkeypatch.chdir(outside)
    res_no_ws = cli_runner.invoke(cli, ["set", "name", "Event"])
    assert res_no_ws.exit_code == 1
