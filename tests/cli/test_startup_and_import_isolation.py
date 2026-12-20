"""Startup import-isolation, lazy service export, and CLI compatibility tests for Phase 5C."""

from __future__ import annotations

import importlib
import os
import subprocess
import sys
from pathlib import Path

import click
import pytest

import csl_ctf_entry
import main as root_main
from ctfshitcli import cli as cli_module
from ctfshitcli import services as services_pkg
from ctfshitcli.commands import TOP_LEVEL_COMMANDS, register_commands


@pytest.mark.cli
@pytest.mark.parametrize("optimize", [False, True])
def test_cli_import_defers_heavy_runtime_dependencies(tmp_path: Path, optimize: bool) -> None:
    """Importing ctfshitcli.cli must not eagerly import heavy runtime modules."""
    repo_src = str(Path(__file__).resolve().parents[2] / "src")
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([repo_src, existing_pp]) if existing_pp else repo_src

    probe_cwd = tmp_path / ("opt" if optimize else "norm")
    probe_cwd.mkdir()

    probe = (
        "import ctfshitcli.cli, ctfshitcli.output_json, sys; "
        "forbidden = ['aiohttp', 'pydantic', 'watchdog', 'sqlite3', 'yarl', 'asyncio', 'tarfile', 'click.shell_completion']; "
        "leaked = [m for m in forbidden if m in sys.modules]; "
        "sys.exit('leaked: ' + ','.join(leaked)) if leaked else None"
    )
    cmd = [sys.executable]
    if optimize:
        cmd.append("-O")
    cmd.extend(["-c", probe])
    proc = subprocess.run(cmd, cwd=str(probe_cwd), env=env, capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr
    assert list(probe_cwd.iterdir()) == []


@pytest.mark.cli
@pytest.mark.unit
def test_services_lazy_exports_preserve_identity_and_dir() -> None:
    """ctfshitcli.services PEP 562 __getattr__ preserves __all__, dir(), identity, and errors."""
    exported_names = list(services_pkg.__all__)
    assert len(exported_names) == 33
    dir_names = set(dir(services_pkg))
    assert set(exported_names).issubset(dir_names)

    from ctfshitcli.services import challenges as ch_mod
    from ctfshitcli.services import configuration as cfg_mod
    from ctfshitcli.services import diagnostics as diag_mod
    from ctfshitcli.services import profiles as prof_mod
    from ctfshitcli.services import status as status_mod
    from ctfshitcli.services import submissions as sub_mod
    from ctfshitcli.services import synchronization as sync_mod

    assert services_pkg.list_challenges_offline is ch_mod.list_challenges_offline
    assert services_pkg.update_workspace_setting is cfg_mod.update_workspace_setting
    assert services_pkg.submit_manual_flag is sub_mod.submit_manual_flag
    assert services_pkg.sync_offline_cache is sync_mod.sync_offline_cache
    assert services_pkg.run_local_diagnostics is diag_mod.run_local_diagnostics
    assert services_pkg.collect_workspace_status is status_mod.collect_workspace_status
    assert services_pkg.list_profiles is prof_mod.list_profiles

    with pytest.raises(AttributeError, match="no attribute"):
        getattr(services_pkg, "nonexistent_service_symbol")


@pytest.mark.cli
def test_entrypoint_and_command_registration_contracts() -> None:
    """Entrypoints, 22+11 commands + hidden scrape, and atomic registration remain intact."""
    assert csl_ctf_entry._bootstrap() is cli_module
    assert csl_ctf_entry.cli is cli_module.cli
    assert csl_ctf_entry.main is cli_module.main
    assert root_main.cli is cli_module.cli
    assert root_main.main is cli_module.main

    assert len(TOP_LEVEL_COMMANDS) == 25
    assert len(cli_module.cli.commands) == 25
    assert cli_module.cli.commands["scrape"].hidden is True

    nested_counts = {
        grp: len(cmd.commands)
        for grp, cmd in cli_module.cli.commands.items()
        if isinstance(cmd, click.Group)
    }
    assert nested_counts == {"hint": 2, "export": 2, "import": 1, "script": 2, "ai": 1, "profile": 5}

    fresh = click.Group()
    fresh.add_command(click.Command("sync"))
    with pytest.raises(ValueError, match="Duplicate CLI command registration"):
        register_commands(fresh)
    assert list(fresh.commands.keys()) == ["sync"]
    assert importlib.import_module("ctfshitcli.cli") is cli_module
