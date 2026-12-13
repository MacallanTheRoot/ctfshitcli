"""Regression tests for hardlink and filesystem-object safety in workspace operations (SEC-05-FU2)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from ctfshitcli.security import supports_dir_fd, write_regular_file_at_fd
from ctfshitcli.workspace_manager import (
    CHALLENGE_META_FILENAME,
    WORKSPACE_CONFIG_FILENAME,
    add_challenge,
    init_workspace,
    update_challenge_meta,
    update_workspace_config,
)


@pytest.mark.unit
def test_config_writes_break_hardlinks_without_modifying_external_sentinel(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    sentinel = tmp_path / "outside_config_sentinel.json"
    sentinel.write_text('{"sentinel": "KEEP_CONFIG"}', encoding="utf-8")

    cfg_path = ws / WORKSPACE_CONFIG_FILENAME
    try:
        os.link(sentinel, cfg_path)
    except OSError:
        pytest.skip("Hardlink creation not permitted in this environment")

    init_workspace(ws, "https://ctf.example.invalid", "ctfd_hl_tok_1", "HL Event", force=True)
    assert sentinel.read_text(encoding="utf-8") == '{"sentinel": "KEEP_CONFIG"}'
    assert cfg_path.stat().st_ino != sentinel.stat().st_ino

    # Re-link and test update_workspace_config
    cfg_path.unlink()
    sentinel2 = tmp_path / "outside_config_sentinel_2.json"
    sentinel2.write_text(cfg_path.read_text(encoding="utf-8") if cfg_path.exists() else '{"ctf_url":"https://ctf.example.invalid","ctf_token":"ctfd_hl_tok_1","api_timeout":15}', encoding="utf-8")
    os.link(sentinel2, cfg_path)
    before_text = sentinel2.read_text(encoding="utf-8")

    update_workspace_config("timeout", "99", workspace_root=ws)
    assert sentinel2.read_text(encoding="utf-8") == before_text
    assert cfg_path.stat().st_ino != sentinel2.stat().st_ino


@pytest.mark.unit
def test_challenge_meta_writes_break_hardlinks_without_modifying_external_sentinel(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.invalid", "ctfd_hl_chal_tok", "HL Chal")

    chal_dir = ws / "web" / "hl"
    chal_dir.mkdir(parents=True)
    sentinel = tmp_path / "outside_meta_sentinel.json"
    sentinel.write_text('{"sentinel": "UNTOUCHED"}', encoding="utf-8")

    meta_path = chal_dir / CHALLENGE_META_FILENAME
    try:
        os.link(sentinel, meta_path)
    except OSError:
        pytest.skip("Hardlink creation not permitted in this environment")

    # 1. add_challenge must atomically replace .challenge.json, leaving hardlinked sentinel untouched
    add_challenge("web/hl", challenge_id=5, points=100, workspace_root=ws)
    assert sentinel.read_text(encoding="utf-8") == '{"sentinel": "UNTOUCHED"}'
    assert meta_path.stat().st_ino != sentinel.stat().st_ino
    assert json.loads(meta_path.read_text(encoding="utf-8"))["id"] == 5

    # 2. update_challenge_meta must also break hardlinks via atomic replacement
    meta_path.unlink()
    sentinel2 = tmp_path / "outside_meta_sentinel_2.json"
    sentinel2.write_text('{"id": 5, "solved": false, "sentinel": "KEEP"}', encoding="utf-8")
    os.link(sentinel2, meta_path)

    update_challenge_meta(chal_dir, solved=True, flag="flag{hl_ok}")
    assert sentinel2.read_text(encoding="utf-8") == '{"id": 5, "solved": false, "sentinel": "KEEP"}'
    assert meta_path.stat().st_ino != sentinel2.stat().st_ino
    assert json.loads(meta_path.read_text(encoding="utf-8"))["solved"] is True


@pytest.mark.unit
def test_write_regular_file_at_fd_cleans_temp_on_replace_failure(tmp_path: Path) -> None:
    if not supports_dir_fd():
        pytest.skip("dir_fd not supported on this platform")

    target = tmp_path / "data.json"
    target.write_text('{"ok": true}', encoding="utf-8")
    dir_fd = os.open(tmp_path, os.O_RDONLY | getattr(os, "O_DIRECTORY"))
    try:
        with patch("os.replace", side_effect=OSError("simulated replace error")):
            with pytest.raises(OSError, match="simulated replace error"):
                write_regular_file_at_fd(dir_fd, "data.json", '{"ok": false}', exclusive=False)
    finally:
        os.close(dir_fd)

    assert target.read_text(encoding="utf-8") == '{"ok": true}'
    assert list(tmp_path.glob("*.tmp")) == []
