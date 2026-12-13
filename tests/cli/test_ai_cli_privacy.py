"""CLI tests for `ctf ai analyze` privacy, dry-run, consent, and non-interactive safety."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from tests.fixtures.helpers import strip_ansi
from tests.fixtures.mock_gemini_server import MockGeminiServer


@pytest.mark.cli
def test_ai_analyze_help_documents_dry_run_and_yes(cli_runner: CliRunner) -> None:
    res = cli_runner.invoke(cli, ["ai", "analyze", "--help"])
    assert res.exit_code == 0
    out = strip_ansi(res.output)
    assert "--dry-run" in out
    assert "--yes" in out


@pytest.mark.cli
def test_ai_analyze_dry_run_offline_preview_and_safe_filename_escaping(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal = tmp_path / "chal_dry"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 5, "name": "dry"}), encoding="utf-8")
    (chal / "solve.py").write_text("print('hi')\n", encoding="utf-8")
    (chal / ".env").write_text("SECRET=canary_env_secret_123\n", encoding="utf-8")
    (chal / "weird[red]name.txt").write_text("benign text\n", encoding="utf-8")

    monkeypatch.chdir(chal)
    res = cli_runner.invoke(cli, ["ai", "analyze", "--dry-run"])
    assert res.exit_code == 0
    out = strip_ansi(res.output)
    assert "Google Gemini API" in out
    assert "solve.py" in out
    assert "weird[red]name.txt" in out
    assert "canary_env_secret_123" not in out
    assert "dry-run" in out.lower() or "no external request" in out.lower()


@pytest.mark.cli
def test_ai_analyze_non_interactive_without_yes_exits_nonzero_without_hanging(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".ctf_config.json").write_text(
        json.dumps(
            {
                "ctf_url": "https://ctf.example.invalid",
                "ctf_token": "ctfd_synthetic_tok",
                "llm_api_key": "AIzaSySyntheticNonInteractive001",
            }
        ),
        encoding="utf-8",
    )
    chal = ws / "web" / "demo"
    chal.mkdir(parents=True)
    (chal / ".challenge.json").write_text(json.dumps({"id": 1, "name": "demo"}), encoding="utf-8")
    (chal / "app.py").write_text("x = 1\n", encoding="utf-8")

    repo_src = str(Path(__file__).resolve().parents[2] / "src")
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([repo_src, existing_pp]) if existing_pp else repo_src

    proc = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "ai", "analyze"],
        cwd=str(chal),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 1
    assert "No module named" not in proc.stderr
    assert "Non-interactive environment detected" in proc.stdout
    assert "AIzaSySyntheticNonInteractive001" not in proc.stdout
    assert "AIzaSySyntheticNonInteractive001" not in proc.stderr


@pytest.mark.cli
def test_ai_analyze_rejects_workspace_root_and_home_dir(
    cli_runner: CliRunner,
    temp_workspace: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)
    res_ws = cli_runner.invoke(cli, ["ai", "analyze", "--dry-run"])
    assert res_ws.exit_code == 1

    home_dir = Path(os.environ["HOME"]) if "HOME" in os.environ else tmp_path
    monkeypatch.chdir(home_dir)
    res_home = cli_runner.invoke(cli, ["ai", "analyze", "--dry-run"])
    assert res_home.exit_code == 1


@pytest.mark.cli
async def test_ai_analyze_yes_flag_and_interactive_confirmation(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mock_gemini_server: MockGeminiServer,
) -> None:
    from ctfshitcli import ai_assistant
    from ctfshitcli.security import parse_http_origin

    ws = tmp_path / "ws"
    ws.mkdir()
    api_key = "AIzaSySyntheticCliApprove001"
    (ws / ".ctf_config.json").write_text(
        json.dumps(
            {
                "ctf_url": "https://ctf.example.invalid",
                "ctf_token": "ctfd_synthetic_tok",
                "llm_api_key": api_key,
            }
        ),
        encoding="utf-8",
    )
    chal = ws / "crypto" / "rsa1"
    chal.mkdir(parents=True)
    (chal / ".challenge.json").write_text(json.dumps({"id": 2, "name": "rsa1"}), encoding="utf-8")
    (chal / "chal.py").write_text("n = 15\n", encoding="utf-8")
    (chal / ".env").write_text("SECRET=must_stay_excluded_under_yes\n", encoding="utf-8")

    endpoint = ai_assistant._GeminiEndpoint(
        origin=parse_http_origin(mock_gemini_server.base_url),
        base_url=mock_gemini_server.base_url,
    )
    monkeypatch.setattr(ai_assistant, "_DEFAULT_GEMINI_ENDPOINT", endpoint)
    monkeypatch.chdir(chal)

    res_yes = await asyncio.to_thread(cli_runner.invoke, cli, ["ai", "analyze", "--yes"])
    assert res_yes.exit_code == 0
    assert len(mock_gemini_server.requests) == 2
    sent_payload = mock_gemini_server.requests[1].raw_body.decode("utf-8")
    assert "must_stay_excluded_under_yes" not in sent_payload
    assert "n = 15" in sent_payload

    # Interactive TTY confirmation: decline (n) and default (Enter) make 0 requests
    mock_gemini_server.requests.clear()
    monkeypatch.setattr(ai_assistant, "_is_interactive_stdin", lambda: True)
    res_no = await asyncio.to_thread(cli_runner.invoke, cli, ["ai", "analyze"], input="n\n")
    assert res_no.exit_code == 1
    assert mock_gemini_server.requests == []

    res_default = await asyncio.to_thread(cli_runner.invoke, cli, ["ai", "analyze"], input="\n")
    assert res_default.exit_code == 1
    assert mock_gemini_server.requests == []

    res_accept = await asyncio.to_thread(cli_runner.invoke, cli, ["ai", "analyze"], input="y\n")
    assert res_accept.exit_code == 0
    assert len(mock_gemini_server.requests) == 2
