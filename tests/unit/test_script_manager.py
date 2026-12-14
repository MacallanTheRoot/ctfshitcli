"""Unit tests for src/script_manager.py (never executes generated scripts)."""

from __future__ import annotations

import ast
import os
from pathlib import Path

import pytest

from ctfshitcli.script_manager import generate_script, get_available_scripts, sanitize_tar_member_mode


@pytest.mark.unit
def test_get_available_scripts_categories() -> None:
    catalog = get_available_scripts()
    assert set(catalog.keys()) >= {"Pwn", "Forensics", "OSINT", "Web", "Crypto", "Reverse", "Stego", "Misc"}
    assert "rsa_basic" in catalog["Crypto"]
    assert "base_converter" in catalog["Misc"]


@pytest.mark.unit
def test_generate_script_writes_valid_python_ast(tmp_path: Path) -> None:
    out_file = generate_script("base_converter", tmp_path)
    assert out_file == tmp_path / "base_converter.py"
    assert out_file.is_file()
    assert os.access(out_file, os.X_OK)
    ast.parse(out_file.read_text(encoding="utf-8"), filename=str(out_file))


@pytest.mark.unit
def test_generate_unknown_script_raises_value_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not found"):
        generate_script("unknown_template_name", tmp_path)


@pytest.mark.unit
def test_sanitize_tar_member_mode_and_nested_extractor_safe_exec_bits(tmp_path: Path) -> None:
    assert sanitize_tar_member_mode(0o755, umask=0o022) == 0o755
    assert sanitize_tar_member_mode(0o700, umask=0o022) == 0o700
    assert sanitize_tar_member_mode(0o644, umask=0o022) == 0o644
    # Strip setuid, setgid, sticky, and world/group write bits
    assert sanitize_tar_member_mode(0o4755, umask=0o022) == 0o755
    assert sanitize_tar_member_mode(0o2755, umask=0o022) == 0o755
    assert sanitize_tar_member_mode(0o1777, umask=0o022) == 0o755

    nested = generate_script("nested_extractor", tmp_path)
    src_text = nested.read_text(encoding="utf-8")
    ast.parse(src_text, filename=str(nested))
    assert "os.chmod(dest, member.mode)" not in src_text
    assert "_safe_chmod_tar_dest(dest, member.mode)" in src_text
    assert "os.path.lexists(dest)" in src_text


@pytest.mark.unit
def test_scripts_mapping_compatibility_view_preserves_order_and_lazy_content() -> None:
    from ctfshitcli.script_manager import SCRIPTS

    expected_order = ["Pwn", "Forensics", "OSINT", "Web", "Crypto", "Reverse", "Stego", "Misc"]
    assert list(SCRIPTS.keys()) == expected_order
    total_scripts = sum(len(cat_scripts) for cat_scripts in SCRIPTS.values())
    assert total_scripts == 25
    assert "base_converter" in SCRIPTS["Misc"]
    assert "description" in SCRIPTS["Misc"]["base_converter"]
    assert "content" in SCRIPTS["Misc"]["base_converter"]
    assert "nonexistent" not in SCRIPTS["Misc"]["base_converter"]
    assert "Multi-base" in SCRIPTS["Misc"]["base_converter"]["description"]
    assert "base64" in SCRIPTS["Misc"]["base_converter"]["content"]
    assert "ret2libc" in SCRIPTS["Pwn"]
    assert "pwntools" in SCRIPTS["Pwn"]["ret2libc"]["description"]
