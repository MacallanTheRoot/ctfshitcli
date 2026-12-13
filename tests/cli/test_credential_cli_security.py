"""CLI regression tests for T2.1 credential redaction, file permissions, and secure input."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.workspace_manager import WORKSPACE_CONFIG_FILENAME
from tests.fixtures.helpers import strip_ansi


def _assert_no_canary(text: str, *canaries: str) -> None:
    for canary in canaries:
        assert canary not in text, f"Synthetic credential canary leaked: {canary!r}"


@pytest.mark.cli
@pytest.mark.parametrize(
    ("key_alias", "canonical", "canary"),
    [
        ("token", "ctf_token", "ctfd_cli_canary_token_abcdef123456"),
        ("token", "ctf_token", "s1"),
        ("llm", "llm_api_key", "AIzaSyCliCanaryKey000011112222"),
        (
            "discord",
            "discord_webhook_url",
            "https://discord.com/api/webhooks/444455556666777788/CliCanarySecret",
        ),
    ],
)
def test_cli_set_redacts_secrets_in_terminal_and_debug_logfile(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
    key_alias: str,
    canonical: str,
    canary: str,
) -> None:
    monkeypatch.chdir(temp_workspace)
    old_token = "ctfd_synthetic_token_0000000000000000"

    res = cli_runner.invoke(cli, ["--log-level", "DEBUG", "set", key_alias, canary])
    assert res.exit_code == 0

    out = strip_ansi(res.output)
    _assert_no_canary(out, canary, old_token)
    assert "[REDACTED]" in out

    log_file = temp_workspace / "ctf_client.log"
    assert log_file.is_file()
    log_text = log_file.read_text(encoding="utf-8")
    _assert_no_canary(log_text, canary, old_token)
    assert "[REDACTED]" in log_text
    assert canonical in log_text

    cfg_path = temp_workspace / WORKSPACE_CONFIG_FILENAME
    cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert cfg_data[canonical] == canary
    if os.name == "posix":
        assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600


@pytest.mark.cli
def test_cli_set_non_sensitive_key_logs_and_displays_value(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)
    res = cli_runner.invoke(cli, ["set", "name", "Canary Event 2026"])
    assert res.exit_code == 0
    out = strip_ansi(res.output)
    assert "Canary Event 2026" in out
    log_text = (temp_workspace / "ctf_client.log").read_text(encoding="utf-8")
    assert "Canary Event 2026" in log_text


@pytest.mark.cli
def test_cli_set_prompt_interactive_input_and_error_cases(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)
    cfg_path = temp_workspace / WORKSPACE_CONFIG_FILENAME
    secret = "ctfd_prompt_canary_secret_987654"

    # 1. Valid --prompt input for sensitive key
    res_ok = cli_runner.invoke(cli, ["set", "token", "--prompt"], input=f"{secret}\n")
    assert res_ok.exit_code == 0
    out = strip_ansi(res_ok.output)
    _assert_no_canary(out, secret)
    assert "[REDACTED]" in out
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["ctf_token"] == secret
    log_text = (temp_workspace / "ctf_client.log").read_text(encoding="utf-8")
    _assert_no_canary(log_text, secret)

    # 2. Both positional VALUE and --prompt rejected with exit code 2
    res_both = cli_runner.invoke(cli, ["set", "token", "extra", "--prompt"])
    assert res_both.exit_code == 2

    # 3. Empty/EOF stdin aborts cleanly without modifying config
    res_eof = cli_runner.invoke(cli, ["set", "token", "--prompt"], input="")
    assert res_eof.exit_code == 1
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["ctf_token"] == secret

    # 4. --help documents --prompt
    res_help = cli_runner.invoke(cli, ["set", "--help"])
    assert res_help.exit_code == 0
    assert "--prompt" in strip_ansi(res_help.output)


@pytest.mark.cli
def test_cli_set_prompt_non_interactive_subprocess_does_not_hang(
    temp_workspace: Path,
) -> None:
    repo_src = str(Path(__file__).resolve().parents[2] / "src")
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([repo_src, existing_pp]) if existing_pp else repo_src
    proc = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "set", "token", "--prompt"],
        cwd=str(temp_workspace),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode != 0
    assert "No module named" not in proc.stderr
    assert "Configuration update aborted" in proc.stdout
    cfg_data = json.loads((temp_workspace / WORKSPACE_CONFIG_FILENAME).read_text(encoding="utf-8"))
    assert cfg_data["ctf_token"] == "ctfd_synthetic_token_0000000000000000"


@pytest.mark.cli
def test_cli_init_prompt_sets_0600_and_does_not_echo_or_log_secret(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    secret = "ctfd_init_prompt_canary_55555"
    res = cli_runner.invoke(
        cli,
        ["init", "https://ctf.example.invalid", "--name", "Prompt Event"],
        input=f"{secret}\n",
    )
    assert res.exit_code == 0
    _assert_no_canary(strip_ansi(res.output), secret)
    cfg_path = tmp_path / "prompt-event" / WORKSPACE_CONFIG_FILENAME
    assert cfg_path.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600
    log_text = (tmp_path / "ctf_client.log").read_text(encoding="utf-8")
    _assert_no_canary(log_text, secret)
