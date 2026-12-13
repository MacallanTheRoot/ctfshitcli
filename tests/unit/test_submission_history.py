"""Unit tests for src/submission_history.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ctfshitcli.submission_history import (
    ATTEMPTS_FILENAME,
    find_attempts_for_challenge,
    load_attempts,
    log_attempt,
)
from ctfshitcli.workspace_manager import add_challenge


@pytest.mark.unit
def test_log_and_load_attempts(tmp_path: Path) -> None:
    chal_dir = tmp_path / "web" / "chal"
    chal_dir.mkdir(parents=True)

    assert load_attempts(chal_dir) == []

    log_attempt(chal_dir, 5, "Chal", "flag{wrong}", "incorrect", "Incorrect", source="submit")
    log_attempt(chal_dir, 5, "Chal", "flag{right}", "correct", "Correct", source="watch")

    attempts = load_attempts(chal_dir)
    assert len(attempts) == 2
    assert attempts[0]["result"] == "incorrect"
    assert attempts[1]["source"] == "watch"
    assert "submitted_at" in attempts[1]


@pytest.mark.unit
def test_load_attempts_handles_corrupt_json(tmp_path: Path) -> None:
    chal_dir = tmp_path / "chal"
    chal_dir.mkdir()
    (chal_dir / ATTEMPTS_FILENAME).write_text("{corrupt", encoding="utf-8")
    assert load_attempts(chal_dir) == []

    (chal_dir / ATTEMPTS_FILENAME).write_text(json.dumps({"not": "a list"}), encoding="utf-8")
    assert load_attempts(chal_dir) == []


@pytest.mark.unit
def test_find_attempts_for_challenge(temp_workspace: Path) -> None:
    created = add_challenge("pwn/bof", challenge_id=77, points=300, workspace_root=temp_workspace)
    chal_dir = created["root"]
    log_attempt(chal_dir, 77, "bof", "flag{pwn}", "correct", "Correct")

    found = find_attempts_for_challenge(temp_workspace, 77)
    assert found is not None
    found_dir, attempts = found
    assert found_dir == chal_dir
    assert len(attempts) == 1

    assert find_attempts_for_challenge(temp_workspace, 9999) is None
