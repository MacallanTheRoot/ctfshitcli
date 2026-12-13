"""Comprehensive resource-safety, path-safety, and output-contract tests for writeup_exporter."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from ctfshitcli.workspace_manager import add_challenge
from ctfshitcli.writeup_exporter import (
    WriteupExportLimits,
    export_writeups,
    export_writeups_detailed,
)


def _mark_solved(ch_dir: Path, *, name: str = "", category: str = "", flag: str = "flag{ok}") -> None:
    meta_path = ch_dir / ".challenge.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["solved"] = True
    meta["flag"] = flag
    if name:
        meta["name"] = name
    if category:
        meta["category"] = category
    meta_path.write_text(json.dumps(meta), encoding="utf-8")


@pytest.mark.unit
def test_writeup_export_ordering_legacy_metadata_missing_and_notes_fallback(temp_workspace: Path) -> None:
    # 1. Mixed solved/unsolved + nested challenge dir + legacy flag-only metadata + notes fallback
    c_web_b = add_challenge("web/beta-chal", challenge_id=1, workspace_root=temp_workspace)["root"]
    (c_web_b / "README.md").write_text("Beta README", encoding="utf-8")
    (c_web_b / "solve.py").write_text("print('```triple```')\n", encoding="utf-8")
    _mark_solved(c_web_b)

    c_web_a = add_challenge("web/easy/alpha-chal", challenge_id=2, workspace_root=temp_workspace)["root"]
    (c_web_a / "notes.txt").write_text("Alpha notes", encoding="utf-8")
    # Legacy metadata: no `solved` key, only non-empty `flag` string
    meta_a = json.loads((c_web_a / ".challenge.json").read_text(encoding="utf-8"))
    meta_a.pop("solved", None)
    meta_a["flag"] = "flag{legacy_ok}"
    (c_web_a / ".challenge.json").write_text(json.dumps(meta_a), encoding="utf-8")

    # Unsolved challenge must not be exported
    add_challenge("pwn/unsolved", challenge_id=3, workspace_root=temp_workspace)

    # Malformed flag type (integer) must NOT be treated as solved
    c_bad_flag = add_challenge("crypto/bad-flag", challenge_id=4, workspace_root=temp_workspace)["root"]
    meta_bad = json.loads((c_bad_flag / ".challenge.json").read_text(encoding="utf-8"))
    meta_bad["solved"] = False
    meta_bad["flag"] = 12345
    (c_bad_flag / ".challenge.json").write_text(json.dumps(meta_bad), encoding="utf-8")

    # Malformed JSON metadata is skipped without crashing
    c_bad_json = add_challenge("rev/broken-json", challenge_id=5, workspace_root=temp_workspace)["root"]
    (c_bad_json / ".challenge.json").write_text("{broken", encoding="utf-8")

    out = temp_workspace / "export" / "writeups.md"
    res = export_writeups_detailed(temp_workspace, out)
    assert res.success is True
    assert res.status == "ok"
    assert res.exported_count == 2
    assert res.category_stats == {"Web": 2}
    assert res.skipped_metadata_errors == 2

    text = out.read_text(encoding="utf-8")
    assert text.index("Beta Chal") < text.index("Easy/Alpha Chal")
    assert "*No README.md found.*" in text
    assert "#### Notes (`notes.txt`)" in text
    assert "````python" in text  # safe fence around triple backticks in solve.py


@pytest.mark.unit
def test_writeup_export_rejects_symlinks_special_files_invalid_utf8_and_distinguishes_unreadable(
    temp_workspace: Path,
    tmp_path: Path,
) -> None:
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("TOP_SECRET_DO_NOT_READ", encoding="utf-8")

    c1 = add_challenge("web/unsafe-inputs", challenge_id=10, workspace_root=temp_workspace)["root"]
    _mark_solved(c1)

    if os.name == "posix":
        # Symlinked README.md pointing outside workspace
        (c1 / "README.md").symlink_to(outside_secret)
        # Invalid UTF-8 solve.py
        (c1 / "solve.py").write_bytes(b"\xff\xfe\xfd")
        # Symlinked directory inside workspace must not be traversed
        outside_dir = tmp_path / "outside_chal_dir"
        outside_dir.mkdir()
        (outside_dir / ".challenge.json").write_text(
            json.dumps({"id": 99, "name": "Outside", "category": "misc", "solved": True}),
            encoding="utf-8",
        )
        (temp_workspace / "sym_dir").symlink_to(outside_dir)

    out = temp_workspace / "out.md"
    res = export_writeups_detailed(temp_workspace, out)
    assert res.success is True
    assert res.exported_count == 1
    assert res.unreadable_sources == (2 if os.name == "posix" else 0)
    content = out.read_text(encoding="utf-8")
    assert "TOP_SECRET_DO_NOT_READ" not in content
    assert "Outside" not in content
    if os.name == "posix":
        # Must NOT falsely claim "No README.md found."
        assert "*No README.md found.*" not in content
        assert "README.md could not be exported" in content
        assert "solve.py could not be exported" in content

    # Special file (FIFO) input is rejected without blocking
    if hasattr(os, "mkfifo"):
        prev_unreadable = res.unreadable_sources
        c_fifo = add_challenge("misc/fifo-chal", challenge_id=11, workspace_root=temp_workspace)["root"]
        _mark_solved(c_fifo)
        os.mkfifo(c_fifo / "README.md")
        res_fifo = export_writeups_detailed(temp_workspace, out)
        assert res_fifo.success is True
        assert res_fifo.unreadable_sources == prev_unreadable + 1
        assert any("fifo-chal" in w for w in res_fifo.warnings)
        assert "README.md could not be exported" in out.read_text(encoding="utf-8")


@pytest.mark.unit
def test_writeup_export_resource_limits_preserve_existing_output(temp_workspace: Path) -> None:
    c1 = add_challenge("web/one", challenge_id=1, workspace_root=temp_workspace)["root"]
    (c1 / "README.md").write_text("A" * 120, encoding="utf-8")
    _mark_solved(c1)

    c2 = add_challenge("web/two", challenge_id=2, workspace_root=temp_workspace)["root"]
    (c2 / "README.md").write_text("B" * 120, encoding="utf-8")
    _mark_solved(c2)

    out = temp_workspace / "existing.md"
    out.write_text("KEEP_EXISTING_BYTES", encoding="utf-8")

    # 1. Directory entry limit
    res_entries = export_writeups_detailed(temp_workspace, out, limits=WriteupExportLimits(max_visited_entries=2))
    assert res_entries.success is False and res_entries.status == "limit_exceeded"
    assert out.read_text(encoding="utf-8") == "KEEP_EXISTING_BYTES"

    # 2. Traversal depth limit (web/one is depth 2)
    res_depth = export_writeups_detailed(temp_workspace, out, limits=WriteupExportLimits(max_traversal_depth=1))
    assert res_depth.success is False and res_depth.status == "limit_exceeded"
    assert out.read_text(encoding="utf-8") == "KEEP_EXISTING_BYTES"

    # 3. Single file byte limit
    res_file = export_writeups_detailed(temp_workspace, out, limits=WriteupExportLimits(max_source_file_bytes=50))
    assert res_file.success is False and res_file.status == "limit_exceeded"
    assert out.read_text(encoding="utf-8") == "KEEP_EXISTING_BYTES"

    # 4. Aggregate source budget
    res_agg = export_writeups_detailed(temp_workspace, out, limits=WriteupExportLimits(max_aggregate_source_bytes=150))
    assert res_agg.success is False and res_agg.status == "limit_exceeded"
    assert out.read_text(encoding="utf-8") == "KEEP_EXISTING_BYTES"

    # 5. Output byte budget
    res_out = export_writeups_detailed(temp_workspace, out, limits=WriteupExportLimits(max_output_bytes=100))
    assert res_out.success is False and res_out.status == "limit_exceeded"
    assert out.read_text(encoding="utf-8") == "KEEP_EXISTING_BYTES"


@pytest.mark.unit
def test_writeup_export_protects_workspace_files_inputs_and_publication_failure(
    temp_workspace: Path,
    tmp_path: Path,
) -> None:
    c1 = add_challenge("web/pub", challenge_id=1, workspace_root=temp_workspace)["root"]
    readme = c1 / "README.md"
    readme.write_text("Original README", encoding="utf-8")
    _mark_solved(c1)

    # 1. Protected output destination (.ctf_config.json, flags.csv)
    cfg_before = (temp_workspace / ".ctf_config.json").read_bytes()
    res_prot = export_writeups_detailed(temp_workspace, temp_workspace / ".ctf_config.json")
    assert res_prot.success is False and res_prot.status == "invalid_output"
    assert (temp_workspace / ".ctf_config.json").read_bytes() == cfg_before

    # 2. Output collision with input source file (README.md)
    res_col = export_writeups_detailed(temp_workspace, readme)
    assert res_col.success is False and res_col.status == "invalid_output"
    assert readme.read_text(encoding="utf-8") == "Original README"

    # 3. Symlink output destination
    if os.name == "posix":
        target = tmp_path / "victim.md"
        target.write_text("VICTIM", encoding="utf-8")
        sym_out = temp_workspace / "sym_out.md"
        sym_out.symlink_to(target)
        res_sym = export_writeups_detailed(temp_workspace, sym_out)
        assert res_sym.success is False and res_sym.status == "invalid_output"
        assert target.read_text(encoding="utf-8") == "VICTIM"

    # 4. Publication failure preserves existing output
    out = temp_workspace / "pub_fail.md"
    out.write_text("PRIOR_CONTENT", encoding="utf-8")
    with patch("ctfshitcli.writeup_exporter.write_text_file_safe_atomic", side_effect=OSError("disk full")):
        res_fail = export_writeups_detailed(temp_workspace, out)
    assert res_fail.success is False and res_fail.status == "write_failed"
    assert out.read_text(encoding="utf-8") == "PRIOR_CONTENT"

    # 5. Successful new export restricts permissions (0600 on POSIX) and tightens existing 0644
    new_out = temp_workspace / "fresh.md"
    ok, count, stats = export_writeups(temp_workspace, new_out)
    assert ok is True and count == 1 and stats == {"Web": 1}
    if os.name == "posix":
        assert stat.S_IMODE(new_out.stat().st_mode) == 0o600
        os.chmod(new_out, 0o644)
        ok_re, _, _ = export_writeups(temp_workspace, new_out)
        assert ok_re is True
        assert stat.S_IMODE(new_out.stat().st_mode) == 0o600


@pytest.mark.unit
def test_writeup_export_coderabbit_hardening_regressions(
    temp_workspace: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Covers PR #10 CodeRabbit writeup findings: post-open OSError, surrogates, challenge.txt, circular symlink, relative parent symlink, whitespace budget."""
    c1 = add_challenge("web/hard", challenge_id=1, workspace_root=temp_workspace)["root"]
    _mark_solved(c1)
    (c1 / "README.md").write_text("   \n\t  ", encoding="utf-8")  # 7 bytes whitespace

    # 1. Whitespace-only source still counts toward aggregate budget (4905761085)
    c2 = add_challenge("web/hard2", challenge_id=2, workspace_root=temp_workspace)["root"]
    _mark_solved(c2)
    (c2 / "README.md").write_text("X" * 10, encoding="utf-8")
    out_ws = temp_workspace / "ws_budget.md"
    res_agg = export_writeups_detailed(
        temp_workspace,
        out_ws,
        limits=WriteupExportLimits(max_aggregate_source_bytes=12),
    )
    assert res_agg.success is False and res_agg.status == "limit_exceeded"

    # 2. Protect challenge.txt from overwrite (4905761074)
    res_chtxt = export_writeups_detailed(temp_workspace, c1 / "challenge.txt")
    assert res_chtxt.success is False and res_chtxt.status == "invalid_output"

    # 3. Lone surrogate in metadata rejected as metadata error rather than crashing export (4905761069)
    c_sur = add_challenge("web/surrogate", challenge_id=3, workspace_root=temp_workspace)["root"]
    (c_sur / ".challenge.json").write_text(
        '{"id": 3, "name": "\\ud800bad", "category": "web", "solved": true}',
        encoding="utf-8",
    )
    out_ok = temp_workspace / "ok.md"
    res_sur = export_writeups_detailed(temp_workspace, out_ok)
    assert res_sur.success is True
    assert res_sur.skipped_metadata_errors == 1

    # 4. Post-open read OSError returns unreadable_sources warning instead of aborting (4905761062)
    with patch("ctfshitcli.writeup_exporter._read_regular_utf8_from_fd", side_effect=OSError("EIO")):
        res_eio = export_writeups_detailed(temp_workspace, out_ok)
    assert res_eio.success is True
    assert res_eio.unreadable_sources >= 1

    # 5. Circular symlink in optional source file does not abort validation; relative symlink parent rejected (4905761078, 4905761080)
    if os.name == "posix":
        loop_a = c1 / "notes.txt"
        loop_b = c1 / "loop_b.txt"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
        res_loop = export_writeups_detailed(temp_workspace, out_ok)
        assert res_loop.success is True

        sym_dir = temp_workspace / "sym_out_dir"
        sym_dir.symlink_to(tmp_path)
        monkeypatch.chdir(temp_workspace)
        res_rel = export_writeups_detailed(temp_workspace, Path("sym_out_dir/out.md"))
        assert res_rel.success is False and res_rel.status == "invalid_output"
