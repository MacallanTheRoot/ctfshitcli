"""Regression tests for workspace initialization preflight validation and ordering (SEC-05-FU1)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.workspace_manager import WORKSPACE_CONFIG_FILENAME, init_workspace


def _make_unsafe_target(ws: Path, target_kind: str, sentinel: Path, tmp_path: Path) -> Path:
    if target_kind == "flags_symlink":
        p = ws / "flags.csv"
        p.symlink_to(sentinel)
        return p
    if target_kind == "flags_dangling":
        p = ws / "flags.csv"
        p.symlink_to(tmp_path / "missing_flags.csv")
        return p
    if target_kind == "flags_dir":
        p = ws / "flags.csv"
        p.mkdir()
        return p
    if target_kind == "notes_symlink":
        p = ws / "notes"
        p.symlink_to(sentinel.parent)
        return p
    if target_kind == "notes_dangling":
        p = ws / "notes"
        p.symlink_to(tmp_path / "missing_notes_dir")
        return p
    if target_kind == "notes_file":
        p = ws / "notes"
        p.write_text("NOT_A_DIR", encoding="utf-8")
        return p
    if target_kind == "gitkeep_symlink":
        (ws / "notes").mkdir(exist_ok=True)
        p = ws / "notes" / ".gitkeep"
        p.symlink_to(sentinel)
        return p
    if target_kind == "gitkeep_dangling":
        (ws / "notes").mkdir(exist_ok=True)
        p = ws / "notes" / ".gitkeep"
        p.symlink_to(tmp_path / "missing_gitkeep")
        return p
    if target_kind == "gitkeep_dir":
        (ws / "notes").mkdir(exist_ok=True)
        p = ws / "notes" / ".gitkeep"
        p.mkdir()
        return p
    raise AssertionError(f"Unknown target_kind: {target_kind}")


@pytest.mark.unit
@pytest.mark.parametrize(
    "target_kind",
    [
        "flags_symlink",
        "flags_dangling",
        "flags_dir",
        "notes_symlink",
        "notes_dangling",
        "notes_file",
        "gitkeep_symlink",
        "gitkeep_dangling",
        "gitkeep_dir",
    ],
)
def test_fresh_init_rejects_unsafe_targets_before_creating_config_and_allows_retry(
    tmp_path: Path,
    target_kind: str,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "sentinel.txt"
    sentinel.write_text("DO_NOT_TOUCH", encoding="utf-8")

    ws = tmp_path / "ws"
    ws.mkdir()
    try:
        bad_target = _make_unsafe_target(ws, target_kind, sentinel, tmp_path)
    except OSError:
        pytest.skip("Symlink creation not permitted in this environment")

    with pytest.raises(ValueError):
        init_workspace(ws, "https://ctf.example.invalid", "ctfd_synthetic_init_1", "Test Event")

    # Config must NOT be created on rejected fresh init
    assert not os.path.lexists(ws / WORKSPACE_CONFIG_FILENAME)
    assert sentinel.read_text(encoding="utf-8") == "DO_NOT_TOUCH"

    # Removing unsafe target allows clean ordinary retry without --force
    if os.path.islink(bad_target) or bad_target.is_file():
        bad_target.unlink()
    elif bad_target.is_dir():
        bad_target.rmdir()

    cfg_path = init_workspace(ws, "https://ctf.example.invalid", "ctfd_synthetic_init_1", "Test Event")
    assert cfg_path.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600


@pytest.mark.unit
@pytest.mark.parametrize("target_kind", ["flags_symlink", "notes_file", "gitkeep_symlink"])
def test_forced_reinit_preserves_existing_config_bytes_and_mode_on_unsafe_target(
    tmp_path: Path,
    target_kind: str,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "sentinel.txt"
    sentinel.write_text("UNTOUCHED", encoding="utf-8")

    ws = tmp_path / "ws"
    ws.mkdir()
    cfg_path = init_workspace(ws, "https://ctf.example.invalid", "ctfd_original_secret", "Original Event")
    if os.name == "posix":
        os.chmod(cfg_path, 0o640)
        original_mode = stat.S_IMODE(cfg_path.stat().st_mode)
    else:
        original_mode = 0
    original_bytes = cfg_path.read_bytes()

    # Replace flags.csv or notes with unsafe target
    if target_kind.startswith("flags"):
        (ws / "flags.csv").unlink()
    elif target_kind == "notes_file":
        (ws / "notes" / ".gitkeep").unlink()
        (ws / "notes").rmdir()
    else:
        (ws / "notes" / ".gitkeep").unlink()

    try:
        _make_unsafe_target(ws, target_kind, sentinel, tmp_path)
    except OSError:
        pytest.skip("Symlink creation not permitted in this environment")

    with pytest.raises(ValueError):
        init_workspace(ws, "https://new.example.invalid", "ctfd_new_secret", "New Event", force=True)

    assert cfg_path.read_bytes() == original_bytes
    if os.name == "posix":
        assert stat.S_IMODE(cfg_path.stat().st_mode) == original_mode
    assert sentinel.read_text(encoding="utf-8") == "UNTOUCHED"


@pytest.mark.unit
def test_forced_reinit_preserves_existing_valid_flags_and_notes_and_cleans_new_aux_on_write_error(
    tmp_path: Path,
) -> None:
    # 1. Valid forced reinit preserves existing flags.csv and notes/ user files
    ws1 = tmp_path / "ws_valid_force"
    ws1.mkdir()
    cfg_path = init_workspace(ws1, "https://ctf.example.invalid", "ctfd_tok_1", "Event 1")
    (ws1 / "flags.csv").write_text("challenge_id,flag,category,name\n1,flag{keep},web,sqli\n", encoding="utf-8")
    user_note = ws1 / "notes" / "recon.txt"
    user_note.write_text("keep my notes", encoding="utf-8")

    init_workspace(ws1, "https://ctf.example.invalid", "ctfd_tok_2", "Event 2", force=True)
    assert "flag{keep}" in (ws1 / "flags.csv").read_text(encoding="utf-8")
    assert user_note.read_text(encoding="utf-8") == "keep my notes"
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["ctf_token"] == "ctfd_tok_2"

    # 2. If config write fails on fresh init, newly created aux files are cleaned up
    ws2 = tmp_path / "ws_write_fail"
    ws2.mkdir()
    with patch("ctfshitcli.workspace_manager.write_secure_json_file", side_effect=OSError("disk full")):
        with pytest.raises(OSError, match="disk full"):
            init_workspace(ws2, "https://ctf.example.invalid", "ctfd_tok_fail", "Fail Event")

    assert not (ws2 / WORKSPACE_CONFIG_FILENAME).exists()
    assert not (ws2 / "flags.csv").exists()
    assert not (ws2 / "notes").exists()


@pytest.mark.cli
def test_cli_init_unsafe_target_exits_one_and_allows_retry_after_cleanup(
    cli_runner: CliRunner,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("SAFE", encoding="utf-8")

    ws = tmp_path / "cli_ws"
    ws.mkdir()
    bad_flags = ws / "flags.csv"
    try:
        bad_flags.symlink_to(outside)
    except OSError:
        pytest.skip("Symlink creation not permitted in this environment")

    res_fail = cli_runner.invoke(
        cli,
        ["init", "https://ctf.example.invalid", "-t", "ctfd_cli_tok", "--path", str(ws)],
    )
    assert res_fail.exit_code == 1
    assert not os.path.lexists(ws / WORKSPACE_CONFIG_FILENAME)

    bad_flags.unlink()
    res_ok = cli_runner.invoke(
        cli,
        ["init", "https://ctf.example.invalid", "-t", "ctfd_cli_tok", "--path", str(ws)],
    )
    assert res_ok.exit_code == 0
    assert (ws / WORKSPACE_CONFIG_FILENAME).is_file()
