"""Unit tests for packaged benign template resources and safe template publication."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from ctfshitcli import templates, workspace_manager
from ctfshitcli.templates import (
    WORKSPACE_TEMPLATES,
    TemplateResourceError,
    UnknownTemplateError,
    get_workspace_template_spec,
    load_workspace_template,
)


@pytest.mark.unit
def test_workspace_templates_lookup_utf8_and_rendering(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Benign workspace templates load deterministically from any CWD with UTF-8 and LF."""
    monkeypatch.chdir(tmp_path)

    assert set(WORKSPACE_TEMPLATES.keys()) == {
        "readme",
        "notes",
        "challenge_description",
    }

    for key in WORKSPACE_TEMPLATES:
        spec = get_workspace_template_spec(key)
        raw = load_workspace_template(key)
        assert isinstance(raw, str) and raw
        assert "\r\n" not in raw
        assert spec.kind == "workspace"

    desc = load_workspace_template("challenge_description")
    assert "Soru açıklaması" in desc

    readme = workspace_manager._readme_template("web", "sql_bypass-1")
    assert "# Sql Bypass 1" in readme
    assert "> **Category:** WEB" in readme
    assert "🔴 Unsolved" in readme
    assert "flag{}" in readme

    notes = workspace_manager._notes_txt_template("crypto", "rsa_demo")
    assert "# RSA_DEMO [CRYPTO]" in notes


@pytest.mark.unit
def test_unknown_and_missing_template_resources_raise_predictable_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown keys raise UnknownTemplateError/ValueError; missing package data raises TemplateResourceError."""
    with pytest.raises(UnknownTemplateError, match="not found"):
        load_workspace_template("nonexistent_workspace_template")


    class _MissingNode:
        def joinpath(self, _part: str) -> "_MissingNode":
            return self

        def is_file(self) -> bool:
            return False

    monkeypatch.setattr(templates.importlib_resources, "files", lambda _pkg: _MissingNode())
    with pytest.raises(TemplateResourceError, match="not found"):
        load_workspace_template("readme")


@pytest.mark.unit
def test_templates_import_performs_no_filesystem_mutation_and_no_cwd_dependence(tmp_path: Path) -> None:
    """Importing ctfshitcli.templates mutates nothing in CWD."""
    clean_cwd = tmp_path / "clean_cwd"
    clean_cwd.mkdir()
    repo_src = str(Path(__file__).resolve().parents[2] / "src")
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([repo_src, existing_pp]) if existing_pp else repo_src

    probe = (
        "import ctfshitcli.templates as t; "
        "assert 'Soru' in t.load_workspace_template('challenge_description')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(clean_cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert list(clean_cwd.iterdir()) == []
