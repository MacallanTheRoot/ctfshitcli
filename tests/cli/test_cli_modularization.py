"""Tests for CLI modularization, explicit command registration, and compatibility contracts."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner

from ctfshitcli import cli_context
from ctfshitcli.cli import cli
from ctfshitcli.commands import TOP_LEVEL_COMMANDS, register_commands
from tests.fixtures.helpers import strip_ansi

EXPECTED_TOP_LEVEL_ORDER = [
    "init",
    "add",
    "list",
    "scrape",
    "pull",
    "submit",
    "bulk",
    "track",
    "config",
    "set",
    "categories",
    "hint",
    "submissions",
    "export",
    "import",
    "watch",
    "sync",
    "script",
    "ai",
    "doctor",
    "status",
    "stats",
    "report",
    "profile",
    "completion",
]

EXPECTED_MODULE_MAP = {
    "init": "ctfshitcli.commands.workspace",
    "add": "ctfshitcli.commands.workspace",
    "list": "ctfshitcli.commands.challenges",
    "scrape": "ctfshitcli.commands.challenges",
    "pull": "ctfshitcli.commands.challenges",
    "categories": "ctfshitcli.commands.challenges",
    "submit": "ctfshitcli.commands.submissions",
    "bulk": "ctfshitcli.commands.submissions",
    "submissions": "ctfshitcli.commands.submissions",
    "track": "ctfshitcli.commands.scoreboard",
    "config": "ctfshitcli.commands.config",
    "set": "ctfshitcli.commands.config",
    "hint": "ctfshitcli.commands.hints",
    "watch": "ctfshitcli.commands.watch",
    "sync": "ctfshitcli.commands.sync",
    "export": "ctfshitcli.commands.export",
    "import": "ctfshitcli.commands.portability",
    "script": "ctfshitcli.commands.script",
    "ai": "ctfshitcli.commands.ai",
    "doctor": "ctfshitcli.commands.doctor",
    "status": "ctfshitcli.commands.status",
    "stats": "ctfshitcli.commands.stats",
    "report": "ctfshitcli.commands.report",
    "profile": "ctfshitcli.commands.profile",
    "completion": "ctfshitcli.commands.completion",
}


@pytest.mark.cli
def test_all_22_commands_and_11_subcommands_registered_with_module_ownership() -> None:
    """All 22 top-level commands and 11 nested commands are registered once in exact order."""
    assert list(cli.commands.keys()) == EXPECTED_TOP_LEVEL_ORDER
    assert [cmd.name for cmd in TOP_LEVEL_COMMANDS] == EXPECTED_TOP_LEVEL_ORDER

    for name, expected_mod in EXPECTED_MODULE_MAP.items():
        cmd = cli.commands[name]
        assert cmd.callback is not None
        assert cmd.callback.__module__ == expected_mod
        assert cmd.hidden is (name == "scrape")

    expected_nested = {
        "hint": ["list", "unlock"],
        "export": ["writeups", "workspace"],
        "import": ["workspace"],
        "script": ["list", "generate"],
        "ai": ["analyze"],
        "profile": ["list", "show", "add", "use", "remove"],
    }
    for group_name, sub_names in expected_nested.items():
        group_cmd = cli.commands[group_name]
        assert isinstance(group_cmd, click.Group)
        assert list(group_cmd.commands.keys()) == sub_names
        for sub_name in sub_names:
            sub_cmd = group_cmd.commands[sub_name]
            assert sub_cmd.callback is not None
            assert sub_cmd.callback.__module__ == EXPECTED_MODULE_MAP[group_name]


@pytest.mark.cli
def test_register_commands_rejects_duplicate_registration() -> None:
    """register_commands() validates all names atomically before mutating root_cli."""
    with pytest.raises(ValueError, match="Duplicate CLI command registration"):
        register_commands(cli)

    fresh_group = click.Group()
    fresh_group.add_command(click.Command("ai"))
    with pytest.raises(ValueError, match="Duplicate CLI command registration"):
        register_commands(fresh_group)
    assert list(fresh_group.commands.keys()) == ["ai"]


@pytest.mark.cli
def test_command_modules_import_without_cli_root_or_cwd_side_effects(tmp_path: Path) -> None:
    """Importing cli_context or any command module does not import ctfshitcli.cli or create files."""
    repo_src = str(Path(__file__).resolve().parents[2] / "src")
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([repo_src, existing_pp]) if existing_pp else repo_src

    probe_cwd = tmp_path / "import_probe"
    probe_cwd.mkdir()

    modules = ["ctfshitcli.cli_context", "ctfshitcli.commands", *sorted(set(EXPECTED_MODULE_MAP.values()))]
    probe = (
        "import importlib, sys; "
        f"mods = {modules!r}; "
        "[importlib.import_module(m) for m in mods]; "
        "sys.exit('circular or eager import of ctfshitcli.cli') "
        "if 'ctfshitcli.cli' in sys.modules else None"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(probe_cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert list(probe_cwd.iterdir()) == []


@pytest.mark.cli
def test_cli_context_is_authoritative_runtime_patch_target(
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Extracted commands resolve shared helpers via ctfshitcli.cli_context at runtime."""
    called: list[Any] = []

    def _fake_load_config(_ctx_obj: Any) -> Any:
        called.append(_ctx_obj)
        raise SystemExit(42)

    monkeypatch.setattr(cli_context, "load_config", _fake_load_config)
    res = cli_runner.invoke(cli, ["categories"])
    assert res.exit_code == 42
    assert len(called) == 1
    assert called[0]["log_level"] == "INFO"


@pytest.mark.cli
def test_hidden_scrape_deprecation_and_help_alias_parity(cli_runner: CliRunner) -> None:
    """Hidden `scrape` remains invocable and `-h`/`--help` parity holds across root and commands."""
    res_root_h = cli_runner.invoke(cli, ["-h"])
    res_root_help = cli_runner.invoke(cli, ["--help"])
    assert res_root_h.exit_code == 0
    assert res_root_help.exit_code == 0
    assert strip_ansi(res_root_h.output) == strip_ansi(res_root_help.output)
    assert strip_ansi(res_root_help.output).count("CSC - CtfShitCli") == 1
    assert "scrape" not in strip_ansi(res_root_help.output)

    res_scrape_help = cli_runner.invoke(cli, ["scrape", "--help"])
    assert res_scrape_help.exit_code == 0
    assert "Deprecated" in strip_ansi(res_scrape_help.output)
