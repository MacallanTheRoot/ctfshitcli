"""Unit tests for src/workspace_manager.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ctfshitcli.workspace_manager import (
    CHALLENGE_META_FILENAME,
    WORKSPACE_CONFIG_FILENAME,
    add_challenge,
    detect_challenge_context,
    find_workspace_root,
    init_workspace,
    update_challenge_meta,
    update_workspace_config,
)


@pytest.mark.unit
def test_init_workspace_creates_expected_layout_and_guards_reinit(tmp_path: Path) -> None:
    ws = tmp_path / "event"
    ws.mkdir()
    cfg_file = init_workspace(
        path=ws,
        ctf_url="https://ctf.example.invalid/",
        ctf_token="ctfd_dummy_token",
        ctf_name="Unit Event",
    )
    assert cfg_file == ws / WORKSPACE_CONFIG_FILENAME
    assert cfg_file.is_file()
    assert (ws / "flags.csv").read_text(encoding="utf-8").startswith("challenge_id,flag,")
    assert (ws / "notes" / ".gitkeep").is_file()

    with pytest.raises(FileExistsError):
        init_workspace(ws, "https://ctf.example.invalid", "ctfd_dummy_token")

    init_workspace(ws, "https://ctf.example.invalid", "ctfd_new_dummy", ctf_name="Forced", force=True)
    data = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert data["ctf_name"] == "Forced"


@pytest.mark.unit
def test_find_workspace_root_from_nested_dir(temp_workspace: Path) -> None:
    deep = temp_workspace / "crypto" / "rsa-one" / "files"
    deep.mkdir(parents=True)
    assert find_workspace_root(deep) == temp_workspace.resolve()
    assert find_workspace_root(temp_workspace.parent) is None


@pytest.mark.unit
def test_add_challenge_and_detect_context(temp_workspace: Path) -> None:
    created = add_challenge(
        challenge_path="web/Login Bypass",
        challenge_id=12,
        points=250,
        description="Bypass admin login.",
        workspace_root=temp_workspace,
    )
    chal_dir = created["root"]
    assert chal_dir == temp_workspace / "web" / "login-bypass"
    assert (chal_dir / "challenge.txt").read_text(encoding="utf-8") == "Bypass admin login."

    meta = detect_challenge_context(chal_dir)
    assert meta is not None
    assert meta["id"] == 12
    assert meta["category"] == "web"
    assert meta["points"] == 250
    assert meta["solved"] is False

    update_challenge_meta(chal_dir, solved=True, flag="flag{ok}")
    updated = json.loads((chal_dir / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    assert updated["solved"] is True
    assert updated["flag"] == "flag{ok}"


@pytest.mark.unit
def test_add_challenge_validation_errors(tmp_path: Path, temp_workspace: Path) -> None:
    with pytest.raises(ValueError):
        add_challenge("invalid_single_segment", workspace_root=temp_workspace)

    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(FileNotFoundError):
        add_challenge("web/test", workspace_root=None)


@pytest.mark.unit
def test_update_workspace_config_aliases_and_validation(temp_workspace: Path) -> None:
    canon, val = update_workspace_config("timeout", "45", workspace_root=temp_workspace)
    assert (canon, val) == ("api_timeout", 45)

    canon2, val2 = update_workspace_config("flag_format", "CTF{}", workspace_root=temp_workspace)
    assert (canon2, val2) == ("flag_format", "CTF{}")

    with pytest.raises(ValueError, match="Unknown config key"):
        update_workspace_config("nonexistent_key", "123", workspace_root=temp_workspace)

    with pytest.raises(ValueError, match="integer"):
        update_workspace_config("poll", "not_an_int", workspace_root=temp_workspace)
