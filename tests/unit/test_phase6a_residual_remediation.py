"""Focused regression tests for all seven Phase 6A CodeRabbit residual findings."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest

from ctfshitcli.config_validators import (
    validate_config_int_value,
    validate_ctf_url_value,
    validate_discord_include_flag_value,
    validate_flag_format_value,
    validate_log_level_value,
)
from ctfshitcli.models import DoctorReport, WorkspaceStatusReport
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin, get_cache_path
from ctfshitcli.output_json import (
    emit_json_document,
    render_json_document,
    serialize_doctor_report,
    serialize_status_report,
    utf8_safe_display,
)
from ctfshitcli.services.challenges import list_challenges_offline
from ctfshitcli.services.diagnostics import run_local_diagnostics
from ctfshitcli.services.status import collect_workspace_status
from ctfshitcli.ui_renderer import render_status_report
from ctfshitcli.workspace_manager import init_workspace


@pytest.mark.unit
def test_4927097569_surrogate_path_utf8_safe_display_and_json_emission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4927097569: Surrogate-escaped POSIX path bytes serialize as valid single-doc UTF-8 JSON."""
    surrogate_str = "/tmp/dir_\udcff_name/şifre"
    safe = utf8_safe_display(surrogate_str)
    assert safe == "/tmp/dir_\\xff_name/şifre"
    safe.encode("utf-8")

    # Ordinary Unicode is preserved untouched
    assert utf8_safe_display("/tmp/şifre_çözüm") == "/tmp/şifre_çözüm"

    surrogate_path = Path(surrogate_str)
    doc_report = DoctorReport(
        overall_status="ok",
        exit_code=0,
        app_version="3.0.0",
        python_version="3.14.8",
        cwd=surrogate_path,
        workspace_root=surrogate_path,
        checks=(),
        counts={"pass": 0, "warning": 0, "fail": 0, "not_applicable": 0},
    )
    doc_payload = serialize_doctor_report(doc_report)
    doc_json = render_json_document(doc_payload)
    assert json.loads(doc_json)["data"]["cwd"] == "/tmp/dir_\\xff_name/şifre"

    st_report = WorkspaceStatusReport(
        status="ok",
        exit_code=0,
        workspace_found=True,
        workspace_root=surrogate_path,
        cwd=surrogate_path,
    )
    st_payload = serialize_status_report(st_report)
    st_json = render_json_document(st_payload)
    assert json.loads(st_json)["data"]["workspace"]["root"] == "/tmp/dir_\\xff_name/şifre"

    # Binary stdout buffer emission succeeds without UnicodeEncodeError
    import io

    buf = io.BytesIO()
    fake_stdout = io.TextIOWrapper(buf, encoding="utf-8")
    monkeypatch.setattr("sys.stdout", fake_stdout)
    emit_json_document(st_payload)
    emitted = buf.getvalue().decode("utf-8")
    assert json.loads(emitted)["data"]["workspace"]["cwd"] == "/tmp/dir_\\xff_name/şifre"


@pytest.mark.unit
def test_4927097575_validators_never_echo_opaque_secret_canaries(tmp_path: Path) -> None:
    """4927097575: Rejected config values (bare opaque tokens) never appear in errors, doctor, or status."""
    opaque_canary = "OPAQUE_CANARY_SECRET_TOKEN_918273645"

    with pytest.raises(ValueError) as e1:
        validate_log_level_value(opaque_canary)
    assert opaque_canary not in str(e1.value)

    with pytest.raises(ValueError) as e2:
        validate_flag_format_value(opaque_canary)
    assert opaque_canary not in str(e2.value)

    with pytest.raises(ValueError) as e3:
        validate_discord_include_flag_value(opaque_canary)
    assert opaque_canary not in str(e3.value)

    with pytest.raises(ValueError) as e4:
        validate_config_int_value(opaque_canary, "api_timeout", min_value=1, max_value=120)
    assert opaque_canary not in str(e4.value)

    with pytest.raises(ValueError) as e5:
        validate_ctf_url_value(opaque_canary)
    assert opaque_canary not in str(e5.value)

    with pytest.raises(ValueError) as e6:
        validate_ctf_url_value(f"https://user:{opaque_canary}@")
    assert opaque_canary not in str(e6.value)

    # Verify doctor and status JSON do not leak opaque canary pasted into .ctf_config.json or .env
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_valid_tok")
    cfg = json.loads((ws / ".ctf_config.json").read_text(encoding="utf-8"))
    cfg["log_level"] = opaque_canary
    cfg["flag_format"] = opaque_canary
    cfg["api_timeout"] = opaque_canary
    (ws / ".ctf_config.json").write_text(json.dumps(cfg), encoding="utf-8")

    doc_rep = run_local_diagnostics(cwd=ws)
    doc_json = render_json_document(serialize_doctor_report(doc_rep))
    assert opaque_canary not in doc_json

    st_rep = collect_workspace_status(cwd=ws)
    st_json = render_json_document(serialize_status_report(st_rep))
    assert opaque_canary not in st_json

    bad_env = tmp_path / "bad.env"
    bad_env.write_text(f"LOG_LEVEL={opaque_canary}\nCTF_URL={opaque_canary}\n", encoding="utf-8")
    doc_env_json = render_json_document(serialize_doctor_report(run_local_diagnostics(cwd=ws, env_path=bad_env)))
    st_env_json = render_json_document(serialize_status_report(collect_workspace_status(cwd=ws, env_path=bad_env)))
    assert opaque_canary not in doc_env_json
    assert opaque_canary not in st_env_json


@pytest.mark.unit
def test_4927097586_inaccessible_default_env_reported_as_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4927097586: PermissionError on default cwd/.env is reported as FAIL, not absent."""
    env_file = tmp_path / ".env"
    env_file.write_text("CTF_URL=https://ctf.example.com\n", encoding="utf-8")

    real_lstat = os.lstat

    def _fake_lstat(path, *args, **kwargs):
        if Path(path) == env_file:
            raise PermissionError(13, "Permission denied", str(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _fake_lstat)
    rep = run_local_diagnostics(cwd=tmp_path)
    by_id = {c.id: c for c in rep.checks}
    assert by_id["config_availability"].severity.value == "FAIL"
    assert by_id["config_validity"].severity.value == "FAIL"


@pytest.mark.unit
def test_4927097599_status_event_origin_matches_resolve_event_url(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4927097599: --env omitting CTF_URL uses exported CTF_URL; blank CTF_URL= in default .env fails."""
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, "https://event-a.example.com", "ctfd_tok_a")
    with OfflineCache(ws, expected_origin=canonical_event_origin("https://event-a.example.com")) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "C1", "category": "web", "value": 100, "solved_by_me": False}],
            event_origin="https://event-a.example.com:443",
            event_name="EventA",
        )

    # Case 1: --env omits CTF_URL while exported CTF_URL points to event-b -> identity_mismatch
    partial_env = tmp_path / "partial.env"
    partial_env.write_text("LOG_LEVEL=INFO\n", encoding="utf-8")
    monkeypatch.setenv("CTF_URL", "https://event-b.example.com")
    rep1 = collect_workspace_status(cwd=ws, env_path=partial_env)
    assert rep1.exit_code == 1
    assert rep1.cache_status == "identity_mismatch"
    assert rep1.event_origin == "https://event-b.example.com:443"

    # Case 2: workspace .ctf_config.json without ctf_url + default .env with blank CTF_URL=
    ws2 = tmp_path / "ws2"
    ws2.mkdir()
    (ws2 / ".ctf_config.json").write_text(json.dumps({"ctf_name": "NoUrl"}), encoding="utf-8")
    (ws2 / ".env").write_text("CTF_URL=\nCTF_TOKEN=ctfd_abc\n", encoding="utf-8")
    rep2 = collect_workspace_status(cwd=ws2)
    assert rep2.exit_code == 1
    assert rep2.config_valid is False
    assert rep2.config_source == "invalid"


@pytest.mark.unit
def test_4927097606_missing_explicit_env_is_unavailable(tmp_path: Path) -> None:
    """4927097606: Missing explicit --env sets config_available=False (present invalid keeps True)."""
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_tok")

    rep_missing = collect_workspace_status(cwd=ws, env_path=tmp_path / "missing.env")
    assert rep_missing.exit_code == 1
    assert rep_missing.config_available is False
    assert rep_missing.config_valid is False
    assert rep_missing.config_source == "invalid"

    bad_env = tmp_path / "bad.env"
    bad_env.write_text("LOG_LEVEL=BOGUS\n", encoding="utf-8")
    rep_bad = collect_workspace_status(cwd=ws, env_path=bad_env)
    assert rep_bad.exit_code == 1
    assert rep_bad.config_available is True
    assert rep_bad.config_valid is False
    assert rep_bad.config_source == "invalid"


@pytest.mark.unit
def test_4927097614_hardlink_under_tabletop_dir_is_unsafe_path(tmp_path: Path) -> None:
    """4927097614: Hardlinked cache in directory named 'tabletop' classifies as unsafe_path, not invalid_schema."""
    ws = tmp_path / "tabletop"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_tok")
    with OfflineCache(ws, expected_origin="https://ctf.example.com:443") as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "C1", "category": "web", "value": 100, "solved_by_me": False}],
            event_origin="https://ctf.example.com:443",
        )
    db_path = get_cache_path(ws)
    os.link(db_path, ws / "hardlink.db")

    st_rep = collect_workspace_status(cwd=ws)
    assert st_rep.cache_status == "unsafe_path"
    doc_rep = run_local_diagnostics(cwd=ws)
    by_id = {c.id: c for c in doc_rep.checks}
    assert by_id["cache_availability"].details["status"] == "unsafe_path"
    assert by_id["cache_compatibility"].details["status"] == "unsafe_path"


@pytest.mark.unit
def test_4927097622_v1_cache_without_origin_shows_unverified(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4927097622: v1 cache metadata without event_origin renders as 'unverified', distinct from 'legacy'."""
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_tok")
    with OfflineCache(ws) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "C1", "category": "web", "value": 100, "solved_by_me": False}],
        )
    # Verify cache_meta has schema_version=1 but no event_origin
    conn = sqlite3.connect(get_cache_path(ws))
    conn.execute("DELETE FROM cache_meta WHERE key = 'event_origin';")
    conn.commit()
    conn.close()

    rep = collect_workspace_status(cwd=ws)
    assert rep.cache_available is True
    assert rep.cache_is_legacy is False
    assert rep.cache_event_origin is None
    assert any("unverified provenance" in w.lower() for w in rep.warnings)

    from io import StringIO

    from rich.console import Console

    from ctfshitcli import ui_renderer

    buf = StringIO()
    monkeypatch.setattr(ui_renderer, "console", Console(file=buf, force_terminal=False, no_color=True))
    render_status_report(rep)
    rendered = buf.getvalue()
    assert "origin: unverified" in rendered
    assert "origin: verified" not in rendered

    list_res = list_challenges_offline(workspace_root=ws, expected_origin="https://ctf.example.com:443")
    assert "unverified event provenance" in list_res.cache_notes
