"""Unit tests for packaged benign template resources and safe template publication."""

from __future__ import annotations

import ast
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from ctfshitcli import script_manager, templates, workspace_manager
from ctfshitcli.templates import (
    BENIGN_SCRIPT_TEMPLATES,
    WORKSPACE_TEMPLATES,
    TemplateResourceError,
    UnknownTemplateError,
    get_benign_script_catalog,
    get_benign_script_spec,
    get_workspace_template_spec,
    list_benign_script_templates,
    load_benign_script_template,
    load_workspace_template,
    render_workspace_template,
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
        "solve_generic",
        "solve_web",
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

    solve_generic = workspace_manager._solve_py_template("misc", "sanity")
    ast.parse(solve_generic, filename="solve_generic.py")
    assert 'description="Solve: sanity [misc]"' in solve_generic

    solve_web = workspace_manager._solve_web_template("web", "login")
    ast.parse(solve_web, filename="solve_web.py")
    assert "session.verify = True" in solve_web

    # Literal braces / $ / registered-token names in replacement values must not be re-processed
    rendered = render_workspace_template(
        "readme",
        {"TITLE": "Test {braces} $var {{CATEGORY_UPPER}}", "CATEGORY_UPPER": "MISC"},
    )
    assert "# Test {braces} $var {{CATEGORY_UPPER}}" in rendered


@pytest.mark.unit
def test_benign_script_templates_metadata_and_valid_ast(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All 10 packaged benign scripts load outside repo checkout and parse as valid Python."""
    monkeypatch.chdir(tmp_path)

    specs = list_benign_script_templates()
    assert len(specs) == 10
    assert len(BENIGN_SCRIPT_TEMPLATES) == 10

    catalog = get_benign_script_catalog()
    assert list(catalog.keys()) == ["Forensics", "Reverse", "Stego", "Misc"]

    for spec in specs:
        assert get_benign_script_spec(spec.name) is spec
        text = load_benign_script_template(spec.name)
        assert "\r\n" not in text
        ast.parse(text, filename=spec.filename)

    assert get_benign_script_spec("ret2libc") is None


@pytest.mark.unit
def test_unknown_and_missing_template_resources_raise_predictable_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown keys raise UnknownTemplateError/ValueError; missing package data raises TemplateResourceError."""
    with pytest.raises(UnknownTemplateError, match="not found"):
        load_workspace_template("nonexistent_workspace_template")

    with pytest.raises(UnknownTemplateError, match="not found"):
        load_benign_script_template("nonexistent_benign_script")

    class _MissingNode:
        def joinpath(self, _part: str) -> "_MissingNode":
            return self

        def is_file(self) -> bool:
            return False

    monkeypatch.setattr(templates.importlib_resources, "files", lambda _pkg: _MissingNode())
    with pytest.raises(TemplateResourceError, match="not found"):
        load_workspace_template("readme")
    with pytest.raises(TemplateResourceError, match="not found"):
        load_benign_script_template("base_converter")


@pytest.mark.unit
def test_publish_template_file_safety_and_failure_preservation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """publish_template_file enforces overwrite refusal, symlink rejection, sibling preservation, and atomic rollback."""
    sibling = tmp_path / "keep_me.txt"
    sibling.write_text("unrelated-bytes", encoding="utf-8")

    target = tmp_path / "synthetic_tool.py"
    synthetic_body = '#!/usr/bin/env python3\nprint("synthetic ok")\n'
    written = script_manager.publish_template_file(synthetic_body, target, force=False, mode=0o755)
    assert written == target
    assert target.read_text(encoding="utf-8") == synthetic_body
    assert os.access(target, os.X_OK)
    assert sibling.read_text(encoding="utf-8") == "unrelated-bytes"

    # Existing-file refusal preserves original bytes
    target.write_text("# user-edited\n", encoding="utf-8")
    with pytest.raises(FileExistsError, match="Refusing to overwrite"):
        script_manager.publish_template_file(synthetic_body, target, force=False)
    assert target.read_text(encoding="utf-8") == "# user-edited\n"

    # Failed atomic publication preserves original bytes
    def _boom(*_args, **_kwargs) -> None:
        raise OSError("simulated atomic write failure")

    monkeypatch.setattr(script_manager, "write_text_file_atomic", _boom)
    with pytest.raises(OSError, match="simulated atomic write failure"):
        script_manager.publish_template_file(synthetic_body, target, force=True)
    assert target.read_text(encoding="utf-8") == "# user-edited\n"
    monkeypatch.undo()

    # Explicit overwrite succeeds
    script_manager.publish_template_file(synthetic_body, target, force=True)
    assert target.read_text(encoding="utf-8") == synthetic_body

    # Reject directory target as non-regular file
    subdir = tmp_path / "subdir_target"
    subdir.mkdir()
    with pytest.raises(ValueError, match="non-regular"):
        script_manager.publish_template_file(synthetic_body, subdir, force=True)

    if os.name == "posix":
        # Reject symlink parent directory
        real_dir = tmp_path / "real_dir"
        real_dir.mkdir()
        link_dir = tmp_path / "link_dir"
        link_dir.symlink_to(real_dir)
        with pytest.raises(ValueError, match="non-directory"):
            script_manager.publish_template_file(synthetic_body, link_dir / "out.py", force=True)

        # Reject symlink target
        outside = tmp_path / "outside.py"
        outside.write_text("# outside\n", encoding="utf-8")
        sym_target = tmp_path / "sym_target.py"
        sym_target.symlink_to(outside)
        with pytest.raises(ValueError, match="symlink"):
            script_manager.publish_template_file(synthetic_body, sym_target, force=True)
        assert outside.read_text(encoding="utf-8") == "# outside\n"

        # Reject FIFO special file if supported
        fifo = tmp_path / "pipe_target"
        os.mkfifo(fifo)
        assert stat.S_ISFIFO(os.lstat(fifo).st_mode)
        with pytest.raises(ValueError, match="non-regular"):
            script_manager.publish_template_file(synthetic_body, fifo, force=True)


@pytest.mark.unit
def test_templates_import_performs_no_filesystem_mutation_and_no_cwd_dependence(tmp_path: Path) -> None:
    """Importing ctfshitcli.templates and ctfshitcli.script_manager mutates nothing in CWD."""
    clean_cwd = tmp_path / "clean_cwd"
    clean_cwd.mkdir()
    repo_src = str(Path(__file__).resolve().parents[2] / "src")
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([repo_src, existing_pp]) if existing_pp else repo_src

    probe = (
        "import ctfshitcli.templates as t, ctfshitcli.script_manager as sm; "
        "assert 'base_converter' in sm.get_available_scripts()['Misc']; "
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
