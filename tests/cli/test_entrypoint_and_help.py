"""CLI characterization tests for entry point, command registration, and help output."""

from __future__ import annotations

import pytest
from click.testing import CliRunner

import csl_ctf_entry
from ctfshitcli.cli import cli
from tests.fixtures.helpers import strip_ansi


@pytest.mark.cli
def test_entry_point_bootstrap_exposes_cli() -> None:
    mod = csl_ctf_entry._bootstrap()
    assert hasattr(mod, "cli")
    assert mod.cli.name == "cli"


@pytest.mark.cli
def test_root_help_lists_expected_commands(cli_runner: CliRunner) -> None:
    result = cli_runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    out = strip_ansi(result.output)
    expected = [
        "init",
        "add",
        "list",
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
        "watch",
        "sync",
        "script",
        "ai",
        "doctor",
        "status",
        "profile",
        "completion",
    ]
    for cmd in expected:
        assert cmd in out, f"Expected command {cmd!r} in root --help"
    # Baseline CLI does not implement --version yet
    assert "--version" not in out


@pytest.mark.cli
@pytest.mark.parametrize(
    "args",
    [
        ["init", "--help"],
        ["add", "--help"],
        ["list", "--help"],
        ["pull", "--help"],
        ["submit", "--help"],
        ["bulk", "--help"],
        ["track", "--help"],
        ["config", "--help"],
        ["set", "--help"],
        ["categories", "--help"],
        ["hint", "--help"],
        ["hint", "list", "--help"],
        ["hint", "unlock", "--help"],
        ["submissions", "--help"],
        ["export", "--help"],
        ["export", "writeups", "--help"],
        ["watch", "--help"],
        ["sync", "--help"],
        ["script", "--help"],
        ["script", "list", "--help"],
        ["script", "generate", "--help"],
        ["ai", "--help"],
        ["ai", "analyze", "--help"],
        ["doctor", "--help"],
        ["status", "--help"],
        ["profile", "--help"],
        ["profile", "list", "--help"],
        ["profile", "show", "--help"],
        ["profile", "add", "--help"],
        ["profile", "use", "--help"],
        ["profile", "remove", "--help"],
        ["completion", "--help"],
    ],
)
def test_subcommand_help_pages_exit_zero(cli_runner: CliRunner, args: list[str]) -> None:
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 0
    assert "Usage:" in strip_ansi(result.output)


@pytest.mark.cli
def test_unknown_command_exits_nonzero(cli_runner: CliRunner) -> None:
    result = cli_runner.invoke(cli, ["definitely-not-a-command"])
    assert result.exit_code == 2


@pytest.mark.cli
@pytest.mark.parametrize(
    "args",
    [
        ["init"],
        ["add"],
        ["set"],
        ["set", "token"],
        ["submit"],
        ["bulk"],
        ["hint", "unlock"],
        ["script", "generate"],
    ],
)
def test_missing_required_arguments_exit_two(cli_runner: CliRunner, args: list[str]) -> None:
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 2
