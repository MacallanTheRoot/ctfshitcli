"""Unit tests for src/writeup_exporter.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ctfshitcli.workspace_manager import add_challenge, update_challenge_meta
from ctfshitcli.writeup_exporter import export_writeups


@pytest.mark.unit
def test_export_writeups_empty_when_none_solved(temp_workspace: Path) -> None:
    add_challenge("web/unsolved", challenge_id=1, workspace_root=temp_workspace)
    out = temp_workspace / "writeups.md"
    ok, count, stats = export_writeups(temp_workspace, out)
    assert (ok, count, stats) == (False, 0, {})
    assert not out.exists()


@pytest.mark.unit
def test_export_writeups_includes_readme_solve_and_notes_fallback(temp_workspace: Path) -> None:
    c1 = add_challenge("web/sqli", challenge_id=1, workspace_root=temp_workspace)["root"]
    (c1 / "README.md").write_text("SQLi writeup notes.", encoding="utf-8")
    (c1 / "solve.py").write_text("print('solved')\n", encoding="utf-8")
    update_challenge_meta(c1, solved=True, flag="flag{sqli}")

    c2 = add_challenge("crypto/caesar", challenge_id=2, workspace_root=temp_workspace)["root"]
    (c2 / "notes.txt").write_text("Shift by 13.", encoding="utf-8")
    meta2 = json.loads((c2 / ".challenge.json").read_text(encoding="utf-8"))
    meta2["flag"] = "flag{rot13}"
    (c2 / ".challenge.json").write_text(json.dumps(meta2), encoding="utf-8")

    out = temp_workspace / "docs" / "writeups.md"
    ok, count, stats = export_writeups(temp_workspace, out)
    assert ok is True
    assert count == 2
    assert stats == {"Crypto": 1, "Web": 1}

    content = out.read_text(encoding="utf-8")
    assert "## Crypto" in content
    assert "## Web" in content
    assert "SQLi writeup notes." in content
    assert "#### Solution Script (`solve.py`)" in content
    assert "*No README.md found.*" in content
    assert "#### Notes (`notes.txt`)" in content
