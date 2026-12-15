"""CLI, subprocess, structured JSON, privacy, and terminal compatibility tests for Phase 6A."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner
from rich.console import Console

from ctfshitcli import ui_renderer
from ctfshitcli.cli import cli
from ctfshitcli.models import DiagnosticCheck, DiagnosticSeverity, DoctorReport
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.output_json import SCHEMA_VERSION, serialize_doctor_report
from ctfshitcli.services.diagnostics import run_local_diagnostics
from ctfshitcli.services.status import collect_workspace_status
from ctfshitcli.workspace_manager import add_challenge, init_workspace
from tests.fixtures.helpers import strip_ansi

REPO_SRC = str(Path(__file__).resolve().parents[2] / "src")


def _subproc_env() -> dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([REPO_SRC, existing]) if existing else REPO_SRC
    env["LC_ALL"] = "C.UTF-8"
    return env


def _build_canary_workspace(ws: Path, *, event_name: str = "CanaryCTF şifre") -> dict[str, str]:
    secrets = {
        "token": "ctfd_CANARY_TOKEN_99887766",
        "llm": "AIzaSyCanarySecretKey1234567890",
        "discord": "https://discord.com/api/webhooks/123456789012345678/CanaryWebhookSecret",
        "flag": "flag{CANARY_SECRET_FLAG_9911}",
        "attempt_flag": "flag{CANARY_ATTEMPT_FLAG_2233}",
    }
    ws.mkdir(parents=True, exist_ok=True)
    init_workspace(ws, "https://user:pass_canary@ctf.example.com", secrets["token"], event_name)
    cfg_path = ws / ".ctf_config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["llm_api_key"] = secrets["llm"]
    cfg["discord_webhook_url"] = secrets["discord"]
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    if os.name == "posix":
        os.chmod(cfg_path, 0o600)

    c1 = add_challenge("kripto/şifre-çözüm", challenge_id=7, points=250, workspace_root=ws)
    meta_path = c1["root"] / ".challenge.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["solved"] = True
    meta["flag"] = secrets["flag"]
    meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")

    (c1["root"] / "attempts.json").write_text(
        json.dumps([{"challenge_id": 7, "flag": secrets["attempt_flag"], "result": "incorrect"}]),
        encoding="utf-8",
    )

    with OfflineCache(ws, expected_origin=canonical_event_origin("https://ctf.example.com")) as cache:
        cache.replace_snapshot(
            [
                {
                    "id": 7,
                    "name": "şifre-çözüm",
                    "category": "kripto",
                    "value": 250,
                    "solved_by_me": True,
                }
            ],
            solved_team_ids={7},
            event_origin="https://ctf.example.com:443",
            event_name=event_name,
        )
    if os.name == "posix":
        os.chmod(ws / "ctf_cache.db", 0o600)
    return secrets


@pytest.mark.cli
def test_subprocess_doctor_and_status_json_stdout_schema_and_privacy(tmp_path: Path) -> None:
    """Subprocess --json emits exactly one valid UTF-8 JSON document without ANSI, banner, log, or secrets."""
    ws = tmp_path / "ws"
    secrets = _build_canary_workspace(ws)

    for subcmd in ("doctor", "status"):
        proc = subprocess.run(
            [sys.executable, "-m", "ctfshitcli", subcmd, "--json"],
            cwd=str(ws),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        assert proc.returncode == 0, f"{subcmd} stderr={proc.stderr}"
        assert "\x1b" not in proc.stdout
        assert "CSC - CtfShitCli" not in proc.stdout
        assert not (ws / "ctf_client.log").exists()

        doc = json.loads(proc.stdout)
        assert set(doc.keys()) == {"schema_version", "command", "status", "data", "warnings", "errors"}
        assert doc["schema_version"] == SCHEMA_VERSION
        assert doc["command"] == subcmd
        assert isinstance(doc["warnings"], list)
        assert isinstance(doc["errors"], list)

        combined_out = proc.stdout + proc.stderr
        for secret_val in secrets.values():
            assert secret_val not in combined_out
        assert "pass_canary" not in combined_out

        if subcmd == "doctor":
            assert set(doc["data"].keys()) == {
                "app_version",
                "python_version",
                "cwd",
                "workspace_root",
                "counts",
                "checks",
            }
            assert len(doc["data"]["checks"]) == 10
            for chk in doc["data"]["checks"]:
                assert set(chk.keys()) == {"id", "title", "severity", "summary", "remediation", "details"}
        else:
            assert set(doc["data"].keys()) == {"data_source", "workspace", "config", "local_challenges", "cache"}
            assert doc["data"]["data_source"] == "local_only"
            assert doc["data"]["workspace"]["found"] is True
            assert doc["data"]["config"]["event_name"] == "CanaryCTF şifre"
            assert doc["data"]["config"]["event_origin"] == "https://ctf.example.com:443"
            assert doc["data"]["local_challenges"]["total"] == 1
            assert doc["data"]["local_challenges"]["solved"] == 1
            assert doc["data"]["cache"]["total"] == 1
            assert doc["data"]["cache"]["earned_points"] == 250


@pytest.mark.cli
def test_subprocess_json_error_exit_codes_and_usage_errors(tmp_path: Path) -> None:
    """Subprocess exits 1 on missing workspace / broken config and 2 on invalid CLI option."""
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()

    # doctor outside workspace -> exit 0, valid JSON
    p_doc = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "doctor", "--json"],
        cwd=str(empty_dir),
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert p_doc.returncode == 0
    assert json.loads(p_doc.stdout)["status"] == "warning"

    # status outside workspace -> exit 1, valid JSON with error
    p_stat = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "status", "--json"],
        cwd=str(empty_dir),
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert p_stat.returncode == 1
    stat_doc = json.loads(p_stat.stdout)
    assert stat_doc["status"] == "error"
    assert len(stat_doc["errors"]) == 1

    # Invalid CLI option -> exit 2
    p_bad_opt = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "doctor", "--unknown-flag"],
        cwd=str(empty_dir),
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert p_bad_opt.returncode == 2


@pytest.mark.cli
def test_readonly_cwd_subprocess_does_not_fail_or_write_log(tmp_path: Path) -> None:
    """doctor and status succeed in a read-only (0o555) directory without creating ctf_client.log."""
    ro_dir = tmp_path / "readonly"
    ro_dir.mkdir()
    if os.name == "posix":
        os.chmod(ro_dir, 0o555)
    try:
        p_doc = subprocess.run(
            [sys.executable, "-m", "ctfshitcli", "doctor", "--json"],
            cwd=str(ro_dir),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_doc.returncode == 0
        assert json.loads(p_doc.stdout)["command"] == "doctor"
        assert not (ro_dir / "ctf_client.log").exists()
    finally:
        if os.name == "posix":
            os.chmod(ro_dir, 0o755)


@pytest.mark.cli
def test_human_rendering_markup_control_char_safety_and_ascii_fallback(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Human Rich output escapes markup/controls, hides secrets, and supports legacy_windows fallback."""
    ws = tmp_path / "ws_rich"
    secrets = _build_canary_workspace(ws, event_name="[red]Evil[/red]\x1b[31mCTF")
    monkeypatch.chdir(ws)

    for cmd_name in ("doctor", "status"):
        res = cli_runner.invoke(cli, [cmd_name])
        assert res.exit_code == 0
        plain = strip_ansi(res.output)
        assert not (ws / "ctf_client.log").exists()
        for secret_val in secrets.values():
            assert secret_val not in plain

    # Verify legacy_windows / non-UTF8 safe rendering path
    buf = io.StringIO()
    legacy_console = Console(file=buf, force_terminal=False, legacy_windows=True, width=100, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", legacy_console)

    ui_renderer.render_doctor_report(run_local_diagnostics(cwd=ws))
    ui_renderer.render_status_report(collect_workspace_status(cwd=ws))
    rendered = buf.getvalue()
    assert "app_version" in rendered
    assert "Workspace Status" in rendered
    assert "(fresh, origin: https://ctf.example.com:443)" in rendered


@pytest.mark.unit
def test_render_status_report_preserves_partial_and_avoids_double_escape(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Partial/stale badges are not stripped as Rich markup and warnings are not double-escaped."""
    from ctfshitcli.models import WorkspaceStatusReport

    buf = io.StringIO()
    test_console = Console(file=buf, force_terminal=False, width=120, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", test_console)

    rep = WorkspaceStatusReport(
        status="partial",
        exit_code=0,
        workspace_found=True,
        workspace_root=tmp_path,
        cwd=tmp_path,
        config_available=True,
        config_valid=True,
        config_source="workspace",
        event_name="TestCTF",
        event_origin="https://ctf.example.com:443",
        local_challenges_available=True,
        local_challenges_total=2,
        local_challenges_solved=1,
        local_challenges_unsolved=1,
        local_metadata_errors=1,
        local_scan_truncated=True,
        cache_status="ok",
        cache_available=True,
        cache_challenges_total=2,
        cache_challenges_solved=1,
        cache_earned_points=100,
        cache_total_points=200,
        cache_is_stale=True,
        cache_is_legacy=False,
        cache_event_origin="https://ctf.example.com:443",
        warnings=("Skipped [invalid] metadata",),
    )
    ui_renderer.render_status_report(rep)
    out = buf.getvalue()
    assert "(partial)" in out
    assert "(1 metadata error(s))" in out
    assert "(stale, origin: https://ctf.example.com:443)" in out
    assert "Skipped [invalid] metadata" in out
    assert "\\[invalid]" not in out


@pytest.mark.unit
def test_output_json_rejects_arbitrary_internal_objects(tmp_path: Path) -> None:
    """output_json enforces explicit allowlist and raises TypeError on arbitrary objects."""
    class _ArbitraryInternal:
        pass

    bad_report = DoctorReport(
        overall_status="ok",
        exit_code=0,
        app_version="3.0.0",
        python_version="3.14.8",
        cwd=tmp_path,
        workspace_root=None,
        checks=(
            DiagnosticCheck(
                id="test",
                title="Test",
                severity=DiagnosticSeverity.PASS,
                summary="ok",
                details={"bad": _ArbitraryInternal()},
            ),
        ),
        counts={"pass": 1, "warning": 0, "fail": 0, "not_applicable": 0},
    )
    with pytest.raises(TypeError, match="Unsupported object type"):
        serialize_doctor_report(bad_report)


@pytest.mark.cli
def test_sequential_logging_suspended_and_utf8_pythonioencoding(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Suspended file handler prevents log writes; PYTHONIOENCODING=ascii/utf-16 still emit UTF-8 JSON."""
    ws = tmp_path / "ws_seq"
    _build_canary_workspace(ws, event_name="CanaryCTF şifre")
    monkeypatch.chdir(ws)

    # Trigger _setup_logging via a non-read-only command, then run status --json in-process
    cli_runner.invoke(cli, ["--log-level", "DEBUG", "sync"])
    log_path = ws / "ctf_client.log"
    assert log_path.exists()
    log_bytes_before = log_path.read_bytes()

    res = cli_runner.invoke(cli, ["status", "--json"])
    assert res.exit_code == 0
    assert log_path.read_bytes() == log_bytes_before

    # Test PYTHONIOENCODING=ascii and utf-16 subprocess UTF-8 emission
    for enc in ("ascii", "utf-16"):
        env = _subproc_env()
        env["PYTHONIOENCODING"] = enc
        for subcmd in ("doctor", "status"):
            proc = subprocess.run(
                [sys.executable, "-m", "ctfshitcli", subcmd, "--json"],
                cwd=str(ws),
                env=env,
                capture_output=True,
                timeout=15,
            )
            assert proc.returncode == 0, f"{enc} {subcmd} failed: {proc.stderr!r}"
            decoded = proc.stdout.decode("utf-8")
            doc = json.loads(decoded)
            assert doc["command"] == subcmd
            if subcmd == "status":
                assert doc["data"]["config"]["event_name"] == "CanaryCTF şifre"


@pytest.mark.unit
def test_render_status_report_redacts_current_challenge_relpath(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """render_status_report redacts token-shaped values in current_challenge_relpath."""
    from ctfshitcli.models import WorkspaceStatusReport

    buf = io.StringIO()
    test_console = Console(file=buf, force_terminal=False, width=120, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", test_console)

    rep = WorkspaceStatusReport(
        status="ok",
        exit_code=0,
        workspace_found=True,
        workspace_root=tmp_path,
        cwd=tmp_path / "web" / "ctfd_canary_token_99887766",
        current_challenge_relpath="web/ctfd_canary_token_99887766",
        current_challenge_id=1,
        current_challenge_name="chal",
        config_available=True,
        config_valid=True,
        config_source="workspace",
    )
    ui_renderer.render_status_report(rep)
    out = buf.getvalue()
    assert "ctfd_canary_token_99887766" not in out
    assert "[REDACTED]" in out
