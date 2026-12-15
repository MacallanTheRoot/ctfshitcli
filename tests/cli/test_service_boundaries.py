"""Import boundary and isolation tests for Phase 4C exceptions, models, and services."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from ctfshitcli.services import resolve_pull_challenge_id, resolve_submission_target


def _run_import_probe(modules: list[str], forbidden: list[str], tmp_path: Path, *, optimize: bool) -> None:
    repo_src = str(Path(__file__).resolve().parents[2] / "src")
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([repo_src, existing_pp]) if existing_pp else repo_src

    probe_cwd = tmp_path / ("probe_opt" if optimize else "probe_norm")
    probe_cwd.mkdir(exist_ok=True)

    probe = (
        "import importlib, sys; "
        f"mods = {modules!r}; "
        f"forbidden = {forbidden!r}; "
        "[importlib.import_module(m) for m in mods]; "
        "leaked = [f for f in forbidden if f in sys.modules]; "
        "sys.exit('forbidden modules imported: ' + ','.join(leaked)) if leaked else None"
    )
    cmd = [sys.executable]
    if optimize:
        cmd.append("-O")
    cmd.extend(["-c", probe])
    proc = subprocess.run(
        cmd,
        cwd=str(probe_cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert list(probe_cwd.iterdir()) == []


@pytest.mark.cli
@pytest.mark.unit
@pytest.mark.parametrize("optimize", [False, True])
def test_services_import_without_cli_or_click(tmp_path: Path, optimize: bool) -> None:
    """Importing exceptions, models, or any service does not import CLI or Click."""
    service_modules = [
        "ctfshitcli.exceptions",
        "ctfshitcli.models",
        "ctfshitcli.submission_outcomes",
        "ctfshitcli.services",
        "ctfshitcli.services.synchronization",
        "ctfshitcli.services.challenges",
        "ctfshitcli.services.submissions",
        "ctfshitcli.services.configuration",
        "ctfshitcli.services.diagnostics",
        "ctfshitcli.services.status",
        "ctfshitcli.output_json",
    ]
    forbidden = [
        "ctfshitcli.cli",
        "ctfshitcli.cli_context",
        "ctfshitcli.commands",
        "click",
    ]
    _run_import_probe(service_modules, forbidden, tmp_path, optimize=optimize)


@pytest.mark.cli
@pytest.mark.unit
@pytest.mark.parametrize("optimize", [False, True])
def test_exceptions_and_models_import_without_aiohttp(tmp_path: Path, optimize: bool) -> None:
    """Importing exceptions, models, or submission_outcomes does not import aiohttp."""
    _run_import_probe(
        ["ctfshitcli.exceptions", "ctfshitcli.models", "ctfshitcli.submission_outcomes", "ctfshitcli.output_json"],
        ["aiohttp", "click", "rich", "ctfshitcli.ui_renderer"],
        tmp_path,
        optimize=optimize,
    )


@pytest.mark.unit
def test_service_validation_raises_domain_exceptions_not_sys_exit(tmp_path: Path) -> None:
    """Direct service helpers raise ValueError rather than calling sys.exit()."""
    with pytest.raises(ValueError, match="Provide --id"):
        resolve_pull_challenge_id(None, cwd=tmp_path)

    with pytest.raises(ValueError, match="Provide --id"):
        resolve_submission_target(None, cwd=tmp_path)

    with pytest.raises(ValueError, match="positive integer"):
        resolve_submission_target(-1, cwd=tmp_path)
