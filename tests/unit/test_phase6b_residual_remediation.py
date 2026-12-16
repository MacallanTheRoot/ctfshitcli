"""Regression tests for Phase 6B residual CodeRabbit findings and Reviewer B redaction note."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli import cli_context
from ctfshitcli.cli import cli
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.workspace_manager import init_workspace
from tests.fixtures.helpers import strip_ansi


@pytest.mark.cli
def test_4933629873_unreadable_config_returns_bounded_json_error_envelope(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4933629873: OSError/PermissionError reading config in list --offline --json returns JSON error envelope."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    ws = tmp_path / "ws_unreadable"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_CANARY_TOK_4933629873", "CanaryCTF")

    assert cli_runner.invoke(cli, ["profile", "add", "unreadable", "--workspace", str(ws)]).exit_code == 0

    cfg_path = ws / ".ctf_config.json"
    if os.name == "posix" and os.geteuid() != 0:
        os.chmod(cfg_path, 0o000)
        try:
            res_prof = cli_runner.invoke(cli, ["list", "--offline", "--json", "--profile", "unreadable"])
            assert res_prof.exit_code == 1
            doc = json.loads(res_prof.output)
            assert doc["schema_version"] == "1.0"
            assert doc["command"] == "list"
            assert doc["status"] == "error"
            assert doc["data"]["cache"]["status"] == "unavailable"
            assert doc["errors"]
            assert "ctfd_CANARY_TOK_4933629873" not in res_prof.output
        finally:
            os.chmod(cfg_path, 0o600)

    # Also verify explicit PermissionError from resolve_offline_expected_origin
    monkeypatch.chdir(ws)

    def _raise_perm(*_args, **_kwargs):
        raise PermissionError("Permission denied for .ctf_config.json ctfd_CANARY_TOK_4933629873")

    monkeypatch.setattr(cli_context, "resolve_offline_expected_origin", _raise_perm)
    res_json = cli_runner.invoke(cli, ["list", "--offline", "--json"])
    assert res_json.exit_code == 1
    doc_json = json.loads(res_json.output)
    assert doc_json["schema_version"] == "1.0"
    assert doc_json["status"] == "error"
    assert doc_json["data"]["cache"]["status"] == "unavailable"
    assert "ctfd_CANARY_TOK_4933629873" not in res_json.output

    res_human = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_human.exit_code == 1
    assert "ctfd_CANARY_TOK_4933629873" not in strip_ansi(res_human.output)
    assert "[REDACTED]" in strip_ansi(res_human.output)


@pytest.mark.cli
def test_4933629886_oversized_cache_meta_fallback_omits_unchecked_metadata(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4933629886: MAX_JSON_OUTPUT_BYTES fallback omits unchecked cache_meta so oversized metadata recovers."""
    ws = tmp_path / "ws_big_meta"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_CANARY_TOK_4933629886", "BigMetaCTF")
    origin = canonical_event_origin("https://ctf.example.com")
    huge_event_name = "OversizedEvent_" + ("X" * 2500)
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "chal-1", "category": "web", "value": 100, "solved_by_me": False}],
            event_origin=origin,
            event_name=huge_event_name,
        )

    monkeypatch.chdir(ws)
    monkeypatch.setattr("ctfshitcli.output_json.MAX_JSON_OUTPUT_BYTES", 1200)

    res = cli_runner.invoke(cli, ["list", "--offline", "--json"])
    assert res.exit_code == 1
    doc = json.loads(res.output)
    assert doc["schema_version"] == "1.0"
    assert doc["status"] == "error"
    assert doc["data"]["cache"]["event_name"] is None
    assert doc["data"]["challenges"] == []
    assert any("maximum size limit" in e for e in doc["errors"])


@pytest.mark.cli
def test_reviewer_b_error_rendering_redacts_secret_canaries(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reviewer B note: human error paths in status and list --offline redact secret canaries without double-escaping."""
    ws = tmp_path / "ws_canary"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_CANARY_TOK_REVIEWER_B", "CanaryCTF")
    monkeypatch.chdir(ws)

    canary_err = (
        "Profile [bad] failed for https://u:pass_canary@ctf.example.com "
        "token=ctfd_CANARY_TOK_REVIEWER_B key=AIzaSyCanaryKey1234567890"
    )

    def _fail_profile(_name: str):
        raise ValueError(canary_err)

    monkeypatch.setattr("ctfshitcli.services.profiles.resolve_profile_workspace", _fail_profile)
    res_status = cli_runner.invoke(cli, ["status", "--profile", "bad"])
    assert res_status.exit_code == 1
    plain_status = strip_ansi(res_status.output)
    assert "ctfd_CANARY_TOK_REVIEWER_B" not in plain_status
    assert "AIzaSyCanaryKey1234567890" not in plain_status
    assert "pass_canary" not in plain_status
    assert "[REDACTED]" in plain_status
    assert "\\[bad]" not in plain_status

    def _fail_profile_entry(_name: str):
        raise ValueError(canary_err)

    monkeypatch.setattr("ctfshitcli.services.profiles.resolve_profile_entry", _fail_profile_entry)
    res_list = cli_runner.invoke(cli, ["list", "--offline", "--profile", "bad"])
    assert res_list.exit_code == 1
    plain_list = strip_ansi(res_list.output)
    assert "ctfd_CANARY_TOK_REVIEWER_B" not in plain_list
    assert "AIzaSyCanaryKey1234567890" not in plain_list
    assert "pass_canary" not in plain_list
    assert "[REDACTED]" in plain_list
    assert "\\[bad]" not in plain_list
