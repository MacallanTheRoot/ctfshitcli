"""Unit regression tests for T3.3 challenge metadata integrity and DEF-007 merge policy."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from ctfshitcli.workspace_manager import (
    CHALLENGE_META_FILENAME,
    add_challenge,
    update_challenge_meta,
)


@pytest.mark.unit
def test_repeated_add_challenge_preserves_solved_flag_timestamp_and_unknown_fields(
    temp_workspace: Path,
) -> None:
    created = add_challenge(
        "web/easy-sqli",
        challenge_id=10,
        points=150,
        description="Initial description.",
        workspace_root=temp_workspace,
    )
    chal_dir = created["root"]
    (chal_dir / "README.md").write_text("# My Writeup\n", encoding="utf-8")
    (chal_dir / "solve.py").write_text("print('exploit')\n", encoding="utf-8")
    (chal_dir / "attachment.bin").write_bytes(b"\x00\x01\x02")

    update_challenge_meta(
        chal_dir,
        solved=True,
        flag="flag{preserved_123}",
        created_at="2025-01-02T03:04:05",
        custom_notes={"author": "alice", "tags": ["sqli"]},
    )

    # Re-scaffold with updated remote points and a different description
    add_challenge(
        "web/easy-sqli",
        challenge_id=10,
        points=200,
        description="Different remote description.",
        workspace_root=temp_workspace,
    )

    meta = json.loads((chal_dir / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    assert meta["id"] == 10
    assert meta["name"] == "easy-sqli"
    assert meta["category"] == "web"
    assert meta["points"] == 200
    assert meta["solved"] is True
    assert meta["flag"] == "flag{preserved_123}"
    assert meta["created_at"] == "2025-01-02T03:04:05"
    assert meta["custom_notes"] == {"author": "alice", "tags": ["sqli"]}

    # Existing user-authored files and challenge.txt must remain untouched
    assert (chal_dir / "challenge.txt").read_text(encoding="utf-8") == "Initial description."
    assert (chal_dir / "README.md").read_text(encoding="utf-8") == "# My Writeup\n"
    assert (chal_dir / "solve.py").read_text(encoding="utf-8") == "print('exploit')\n"
    assert (chal_dir / "attachment.bin").read_bytes() == b"\x00\x01\x02"


@pytest.mark.unit
def test_add_challenge_preserves_zero_points_and_missing_optional_fields(temp_workspace: Path) -> None:
    chal_dir = add_challenge("misc/zero-pts", challenge_id=20, points=0, workspace_root=temp_workspace)["root"]
    meta1 = json.loads((chal_dir / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    assert meta1["points"] == 0

    # Re-scaffold with points=None -> must preserve existing 0
    add_challenge("misc/zero-pts", challenge_id=None, points=None, workspace_root=temp_workspace)
    meta2 = json.loads((chal_dir / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    assert meta2["id"] == 20
    assert meta2["points"] == 0

    # Explicit remote update to 100 then back to 0 must persist both transitions
    add_challenge("misc/zero-pts", challenge_id=20, points=100, workspace_root=temp_workspace)
    meta_mid = json.loads((chal_dir / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    assert meta_mid["points"] == 100
    add_challenge("misc/zero-pts", challenge_id=20, points=0, workspace_root=temp_workspace)
    meta3 = json.loads((chal_dir / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    assert meta3["points"] == 0


@pytest.mark.unit
def test_add_challenge_fails_closed_on_conflicting_id_malformed_and_non_object_json(
    temp_workspace: Path,
) -> None:
    chal_dir = add_challenge("crypto/rsa", challenge_id=30, points=300, workspace_root=temp_workspace)["root"]
    update_challenge_meta(chal_dir, solved=True, flag="flag{rsa}")
    meta_path = chal_dir / CHALLENGE_META_FILENAME
    original_bytes = meta_path.read_bytes()

    # Conflicting challenge_id must fail closed without touching metadata
    with pytest.raises(ValueError, match="conflict"):
        add_challenge("crypto/rsa", challenge_id=999, points=300, workspace_root=temp_workspace)
    assert meta_path.read_bytes() == original_bytes

    # Ambiguous boolean existing id must fail closed
    meta_path.write_text(json.dumps({"id": True, "name": "rsa"}), encoding="utf-8")
    bool_bytes = meta_path.read_bytes()
    with pytest.raises(ValueError, match="Ambiguous or invalid"):
        add_challenge("crypto/rsa", challenge_id=30, workspace_root=temp_workspace)
    assert meta_path.read_bytes() == bool_bytes

    # Malformed JSON must fail closed and preserve exact bytes
    meta_path.write_text("{corrupt_json", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed"):
        add_challenge("crypto/rsa", challenge_id=30, workspace_root=temp_workspace)
    assert meta_path.read_text(encoding="utf-8") == "{corrupt_json"

    # Non-object JSON (array and null) must fail closed and preserve exact bytes
    meta_path.write_text('["not", "an", "object"]', encoding="utf-8")
    with pytest.raises(ValueError, match="expected JSON object"):
        add_challenge("crypto/rsa", challenge_id=30, workspace_root=temp_workspace)
    assert meta_path.read_text(encoding="utf-8") == '["not", "an", "object"]'

    meta_path.write_text("null", encoding="utf-8")
    with pytest.raises(ValueError, match="expected JSON object"):
        add_challenge("crypto/rsa", challenge_id=30, workspace_root=temp_workspace)
    assert meta_path.read_text(encoding="utf-8") == "null"

    # Write-side size limit check rejects oversized metadata before replacing
    meta_path.write_text(json.dumps({"id": 30, "solved": True, "flag": "flag{rsa}"}), encoding="utf-8")
    before_limit = meta_path.read_bytes()
    with patch("ctfshitcli.workspace_manager.MAX_META_JSON_BYTES", len(before_limit) + 5):
        with pytest.raises(ValueError, match="size limit"):
            add_challenge("crypto/rsa", challenge_id=30, points=999, workspace_root=temp_workspace)
    assert meta_path.read_bytes() == before_limit


@pytest.mark.unit
def test_add_challenge_preserves_legacy_minimal_meta_restrictive_mode_and_fallback(
    temp_workspace: Path,
) -> None:
    chal_dir = temp_workspace / "pwn" / "legacy"
    chal_dir.mkdir(parents=True)
    meta_path = chal_dir / CHALLENGE_META_FILENAME
    meta_path.write_text(json.dumps({"solved": True, "flag": "flag{legacy}"}), encoding="utf-8")
    if os.name == "posix":
        os.chmod(meta_path, 0o600)

    # POSIX path
    add_challenge("pwn/legacy", challenge_id=40, points=400, workspace_root=temp_workspace)
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["id"] == 40
    assert meta["points"] == 400
    assert meta["solved"] is True
    assert meta["flag"] == "flag{legacy}"
    assert meta["name"] == "legacy"
    assert meta["category"] == "pwn"
    if os.name == "posix":
        assert stat.S_IMODE(meta_path.stat().st_mode) == 0o600

    # Non-POSIX fallback path (supports_dir_fd=False)
    with patch("ctfshitcli.workspace_manager.supports_dir_fd", return_value=False):
        add_challenge("pwn/legacy", challenge_id=40, points=450, workspace_root=temp_workspace)
    meta_fb = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta_fb["points"] == 450
    assert meta_fb["solved"] is True
    assert meta_fb["flag"] == "flag{legacy}"
    if os.name == "posix":
        assert stat.S_IMODE(meta_path.stat().st_mode) == 0o600


@pytest.mark.unit
def test_nested_unicode_rescaffold_hardlink_and_replace_failure(
    temp_workspace: Path,
    tmp_path: Path,
) -> None:
    chal_dir = add_challenge(
        "kripto/kolay/şifre çözüm",
        challenge_id=77,
        points=250,
        workspace_root=temp_workspace,
    )["root"]
    update_challenge_meta(chal_dir, solved=True, flag="flag{unicode_ok}")

    # Re-scaffold nested Unicode challenge -> preserves solved & flag
    add_challenge("kripto/kolay/şifre çözüm", challenge_id=77, points=300, workspace_root=temp_workspace)
    meta = json.loads((chal_dir / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    assert meta["solved"] is True
    assert meta["flag"] == "flag{unicode_ok}"
    assert meta["points"] == 300

    # Failure during os.replace preserves original bytes
    meta_path = chal_dir / CHALLENGE_META_FILENAME
    original_bytes = meta_path.read_bytes()
    with patch("os.replace", side_effect=OSError("replace failed")):
        with pytest.raises(OSError, match="replace failed"):
            add_challenge("kripto/kolay/şifre çözüm", challenge_id=77, points=500, workspace_root=temp_workspace)
    assert meta_path.read_bytes() == original_bytes
    assert list(chal_dir.glob("*.tmp")) == []

    # Hardlinked .challenge.json breaks hardlink without modifying external sentinel
    sentinel = tmp_path / "external_meta_sentinel.json"
    sentinel.write_bytes(original_bytes)
    meta_path.unlink()
    try:
        os.link(sentinel, meta_path)
    except OSError:
        pytest.skip("Hardlink creation not permitted")

    add_challenge("kripto/kolay/şifre çözüm", challenge_id=77, points=350, workspace_root=temp_workspace)
    assert sentinel.read_bytes() == original_bytes
    assert meta_path.stat().st_ino != sentinel.stat().st_ino
    updated = json.loads(meta_path.read_text(encoding="utf-8"))
    assert updated["solved"] is True
    assert updated["flag"] == "flag{unicode_ok}"
    assert updated["points"] == 350

