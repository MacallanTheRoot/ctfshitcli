"""Unit tests for src/script_manager.py (never executes generated scripts)."""

from __future__ import annotations

import ast
import os
from pathlib import Path

import pytest

from src.script_manager import generate_script, get_available_scripts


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
