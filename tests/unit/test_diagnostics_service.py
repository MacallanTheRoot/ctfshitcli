"""Unit tests for the read-only local diagnostics service (`T6.1` / `ctf doctor`)."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest

from ctfshitcli.models import DiagnosticSeverity
from ctfshitcli.offline_cache import CacheLimits, OfflineCache, canonical_event_origin
from ctfshitcli.security import supports_dir_fd
from ctfshitcli.services.diagnostics import probe_workspace_root, run_local_diagnostics
from ctfshitcli.workspace_manager import init_workspace


def _create_healthy_workspace(ws: Path, *, origin: str = "https://ctf.example.com") -> None:
    ws.mkdir(parents=True, exist_ok=True)
    init_workspace(ws, origin, "ctfd_canary_token_abcdef123456", "CanaryCTF")
    with OfflineCache(ws, expected_origin=canonical_event_origin(origin)) as cache:
        cache.replace_snapshot(
            [
                {
                    "id": 1,
                    "name": "sanity",
                    "category": "misc",
                    "value": 100,
                    "description": "hello",
                    "files": [],
                    "solved_by_me": True,
                }
            ],
            solved_team_ids={1},
            event_origin=canonical_event_origin(origin),
            event_name="CanaryCTF",
        )
    if os.name == "posix":
        os.chmod(ws / "ctf_cache.db", 0o600)


@pytest.mark.unit
def test_doctor_healthy_local_installation_and_read_only(tmp_path: Path) -> None:
    """Healthy workspace passes all 10 checks with zero writes or log files."""
    ws = tmp_path / "ws"
    _create_healthy_workspace(ws)
    before_files = sorted(p.name for p in ws.iterdir() if not p.name.startswith("ctf_cache.db-"))
    db_bytes_before = (ws / "ctf_cache.db").read_bytes()
    cfg_bytes_before = (ws / ".ctf_config.json").read_bytes()

    report = run_local_diagnostics(cwd=ws)

    assert report.exit_code == 0
    expected_warnings = 0
    if sys.version_info[:2] == (3, 9):
        expected_warnings += 2
    elif not supports_dir_fd():
        expected_warnings += 1
    if expected_warnings:
        assert report.overall_status == "warning"
        assert report.counts == {
            "pass": 10 - expected_warnings,
            "warning": expected_warnings,
            "fail": 0,
            "not_applicable": 0,
        }
    else:
        assert report.overall_status == "ok"
        assert report.counts == {"pass": 10, "warning": 0, "fail": 0, "not_applicable": 0}
    assert report.workspace_root == ws.resolve()
    assert not (ws / "ctf_client.log").exists()
    assert sorted(p.name for p in ws.iterdir() if not p.name.startswith("ctf_cache.db-")) == before_files
    assert (ws / "ctf_cache.db").read_bytes() == db_bytes_before
    assert (ws / ".ctf_config.json").read_bytes() == cfg_bytes_before
    wal_path = ws / "ctf_cache.db-wal"
    if wal_path.exists():
        assert wal_path.stat().st_size == 0
    # Never expose raw secret values in check summaries or details
    serialized = repr(report)
    assert "ctfd_canary_token_abcdef123456" not in serialized


@pytest.mark.unit
def test_doctor_missing_workspace_outside_project(tmp_path: Path) -> None:
    """Missing workspace outside a project reports WARNING (exit 0) and N/A cache checks."""
    empty_dir = tmp_path / "outside"
    empty_dir.mkdir()

    report = run_local_diagnostics(cwd=empty_dir)
    by_id = {c.id: c for c in report.checks}

    assert report.exit_code == 0
    assert report.overall_status == "warning"
    assert by_id["workspace_discovery"].severity == DiagnosticSeverity.WARNING
    assert by_id["config_availability"].severity == DiagnosticSeverity.WARNING
    assert by_id["config_validity"].severity == DiagnosticSeverity.NOT_APPLICABLE
    assert by_id["cache_availability"].severity == DiagnosticSeverity.NOT_APPLICABLE
    assert by_id["cache_compatibility"].severity == DiagnosticSeverity.NOT_APPLICABLE
    assert not (empty_dir / "ctf_client.log").exists()


@pytest.mark.unit
def test_doctor_broken_workspace_symlink_or_dir_fails(tmp_path: Path) -> None:
    """Symlink or directory named .ctf_config.json is distinguished as broken (FAIL, exit 1)."""
    broken_dir = tmp_path / "broken_dir"
    broken_dir.mkdir()
    (broken_dir / ".ctf_config.json").mkdir()

    found, err = probe_workspace_root(broken_dir)
    assert found is None
    assert err is not None
    assert "non-regular" in err

    report = run_local_diagnostics(cwd=broken_dir)
    by_id = {c.id: c for c in report.checks}
    assert report.exit_code == 1
    assert report.overall_status == "error"
    assert by_id["workspace_discovery"].severity == DiagnosticSeverity.FAIL

    if hasattr(os, "symlink"):
        sym_dir = tmp_path / "broken_sym"
        sym_dir.mkdir()
        (sym_dir / ".ctf_config.json").symlink_to(tmp_path / "nonexistent.json")
        report_sym = run_local_diagnostics(cwd=sym_dir)
        assert report_sym.exit_code == 1
        assert {c.id: c for c in report_sym.checks}["workspace_discovery"].severity == DiagnosticSeverity.FAIL


@pytest.mark.unit
def test_doctor_malformed_and_credential_less_configs(tmp_path: Path) -> None:
    """Malformed config fails while preserving bytes; missing token warns without failing."""
    bad_ws = tmp_path / "bad_ws"
    bad_ws.mkdir()
    cfg_path = bad_ws / ".ctf_config.json"
    bad_bytes = b"{not-json-at-all"
    cfg_path.write_bytes(bad_bytes)

    report_bad = run_local_diagnostics(cwd=bad_ws)
    by_id_bad = {c.id: c for c in report_bad.checks}
    assert report_bad.exit_code == 1
    assert by_id_bad["config_availability"].severity == DiagnosticSeverity.PASS
    assert by_id_bad["config_validity"].severity == DiagnosticSeverity.FAIL
    assert cfg_path.read_bytes() == bad_bytes

    # Credential-less valid config -> WARNING, exit 0
    no_tok_ws = tmp_path / "no_tok_ws"
    no_tok_ws.mkdir()
    no_tok_cfg = no_tok_ws / ".ctf_config.json"
    no_tok_cfg.write_text(json.dumps({"ctf_url": "https://ctf.example.com", "max_retries": False}), encoding="utf-8")
    if os.name == "posix":
        os.chmod(no_tok_cfg, 0o600)

    report_notok = run_local_diagnostics(cwd=no_tok_ws)
    by_id_notok = {c.id: c for c in report_notok.checks}
    assert report_notok.exit_code == 0
    assert by_id_notok["config_validity"].severity == DiagnosticSeverity.WARNING
    assert "ctf_token" in by_id_notok["config_validity"].summary
    assert "max_retries" in by_id_notok["config_validity"].summary


@pytest.mark.unit
def test_doctor_inaccessible_and_permissive_paths(tmp_path: Path) -> None:
    """Permissive config warns; hardlinks/symlinks fail; read-only cwd warns without writing."""
    ws = tmp_path / "perm_ws"
    _create_healthy_workspace(ws)
    if os.name == "posix":
        os.chmod(ws / ".ctf_config.json", 0o644)

    report_perm = run_local_diagnostics(cwd=ws)
    by_id = {c.id: c for c in report_perm.checks}
    if os.name == "posix":
        assert by_id["filesystem_permissions"].severity == DiagnosticSeverity.WARNING
        assert "0o600" in by_id["filesystem_permissions"].summary
        os.chmod(ws / ".ctf_config.json", 0o600)

    # Hardlinked .ctf_config.json -> FAIL
    if hasattr(os, "link"):
        hl_target = tmp_path / "hardlink_copy.json"
        os.link(ws / ".ctf_config.json", hl_target)
        report_hl = run_local_diagnostics(cwd=ws)
        assert report_hl.exit_code == 1
        assert {c.id: c for c in report_hl.checks}["filesystem_permissions"].severity == DiagnosticSeverity.FAIL
        hl_target.unlink()

    # Read-only cwd (0o555) -> WARNING (not FAIL) and no writes
    ro_dir = tmp_path / "ro_dir"
    ro_dir.mkdir()
    if os.name == "posix":
        os.chmod(ro_dir, 0o555)
    try:
        report_ro = run_local_diagnostics(cwd=ro_dir)
        assert report_ro.exit_code == 0
        assert {c.id: c for c in report_ro.checks}["filesystem_permissions"].severity == DiagnosticSeverity.WARNING
    finally:
        if os.name == "posix":
            os.chmod(ro_dir, 0o755)


@pytest.mark.unit
def test_doctor_cache_states_stale_legacy_corrupt_and_mismatch(tmp_path: Path) -> None:
    """Cache availability and compatibility checks accurately classify all cache states."""
    # 1. Missing cache -> WARNING, compat N/A
    ws_miss = tmp_path / "ws_miss"
    ws_miss.mkdir()
    init_workspace(ws_miss, "https://ctf.example.com", "ctfd_tok_123456", "Event")
    rep_miss = run_local_diagnostics(cwd=ws_miss)
    m_by_id = {c.id: c for c in rep_miss.checks}
    assert rep_miss.exit_code == 0
    assert m_by_id["cache_availability"].severity == DiagnosticSeverity.WARNING
    assert m_by_id["cache_compatibility"].severity == DiagnosticSeverity.NOT_APPLICABLE

    # 2. Stale cache -> WARNING
    ws_stale = tmp_path / "ws_stale"
    _create_healthy_workspace(ws_stale)
    stale_conn = sqlite3.connect(ws_stale / "ctf_cache.db")
    try:
        stale_conn.execute(
            "UPDATE cache_meta SET value = '2024-01-01T00:00:00+00:00' WHERE key = 'last_sync_at';"
        )
        stale_conn.execute("UPDATE challenges SET synced_at = '2024-01-01T00:00:00+00:00';")
        stale_conn.commit()
    finally:
        stale_conn.close()
    rep_stale = run_local_diagnostics(cwd=ws_stale, cache_limits=CacheLimits(stale_after_seconds=3600))
    stale_by_id = {c.id: c for c in rep_stale.checks}
    assert rep_stale.exit_code == 0
    assert stale_by_id["cache_availability"].severity == DiagnosticSeverity.WARNING
    assert stale_by_id["cache_availability"].details["is_stale"] is True
    assert stale_by_id["cache_compatibility"].severity == DiagnosticSeverity.PASS

    # 3. Legacy cache (no cache_meta) -> compat WARNING
    ws_leg = tmp_path / "ws_leg"
    ws_leg.mkdir()
    init_workspace(ws_leg, "https://ctf.example.com", "ctfd_tok_123456", "Event")
    conn = sqlite3.connect(ws_leg / "ctf_cache.db")
    try:
        conn.execute(
            "CREATE TABLE challenges (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL DEFAULT '', "
            "value INTEGER NOT NULL DEFAULT 0, description TEXT, files_json TEXT NOT NULL DEFAULT '[]', "
            "solved_by_me INTEGER NOT NULL DEFAULT 0, solved_by_team INTEGER NOT NULL DEFAULT 0, synced_at TEXT NOT NULL)"
        )
        conn.execute("INSERT INTO challenges (id, name, synced_at) VALUES (1, 'c1', '2025-01-01T00:00:00+00:00')")
        conn.commit()
    finally:
        conn.close()
    if os.name == "posix":
        os.chmod(ws_leg / "ctf_cache.db", 0o600)
    rep_leg = run_local_diagnostics(cwd=ws_leg)
    l_by_id = {c.id: c for c in rep_leg.checks}
    assert rep_leg.exit_code == 0
    assert l_by_id["cache_compatibility"].severity == DiagnosticSeverity.WARNING

    # 4. Identity mismatch -> cache_compatibility FAIL, exit 1
    ws_mis = tmp_path / "ws_mis"
    _create_healthy_workspace(ws_mis, origin="https://event-a.example.com")
    # Update config to different URL
    cfg_data = json.loads((ws_mis / ".ctf_config.json").read_text(encoding="utf-8"))
    cfg_data["ctf_url"] = "https://event-b.example.com"
    (ws_mis / ".ctf_config.json").write_text(json.dumps(cfg_data), encoding="utf-8")
    rep_mis = run_local_diagnostics(cwd=ws_mis)
    mis_by_id = {c.id: c for c in rep_mis.checks}
    assert rep_mis.exit_code == 1
    assert mis_by_id["cache_availability"].severity == DiagnosticSeverity.PASS
    assert mis_by_id["cache_compatibility"].severity == DiagnosticSeverity.FAIL

    # 5. Corrupt cache -> FAIL, exit 1
    ws_cor = tmp_path / "ws_cor"
    ws_cor.mkdir()
    init_workspace(ws_cor, "https://ctf.example.com", "ctfd_tok_123456", "Event")
    (ws_cor / "ctf_cache.db").write_bytes(b"not-a-sqlite-db")
    if os.name == "posix":
        os.chmod(ws_cor / "ctf_cache.db", 0o600)
    rep_cor = run_local_diagnostics(cwd=ws_cor)
    assert rep_cor.exit_code == 1
    assert {c.id: c for c in rep_cor.checks}["cache_availability"].severity == DiagnosticSeverity.FAIL


@pytest.mark.unit
def test_doctor_python_versions_and_dependency_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Python <3.9 fails, 3.9 warns, missing/outdated deps report FAIL/WARNING."""
    d = tmp_path / "d"
    d.mkdir()

    rep_old = run_local_diagnostics(cwd=d, python_version_info=(3, 8, 18))
    assert {c.id: c for c in rep_old.checks}["python_runtime"].severity == DiagnosticSeverity.FAIL
    assert rep_old.exit_code == 1

    rep_39 = run_local_diagnostics(cwd=d, python_version_info=(3, 9, 25))
    by_39 = {c.id: c for c in rep_39.checks}
    assert by_39["python_runtime"].severity == DiagnosticSeverity.WARNING
    assert by_39["dependency_limitations"].severity == DiagnosticSeverity.WARNING

    real_version = importlib_metadata.version

    def _fake_missing(pkg: str) -> str:
        if pkg == "yarl":
            raise importlib_metadata.PackageNotFoundError(pkg)
        return real_version(pkg)

    monkeypatch.setattr(importlib_metadata, "version", _fake_missing)
    rep_miss_dep = run_local_diagnostics(cwd=d)
    assert {c.id: c for c in rep_miss_dep.checks}["runtime_dependencies"].severity == DiagnosticSeverity.FAIL
    assert rep_miss_dep.exit_code == 1

    def _fake_old(pkg: str) -> str:
        if pkg == "yarl":
            return "1.0.0"
        return real_version(pkg)

    monkeypatch.setattr(importlib_metadata, "version", _fake_old)
    rep_old_dep = run_local_diagnostics(cwd=d)
    assert {c.id: c for c in rep_old_dep.checks}["runtime_dependencies"].severity == DiagnosticSeverity.WARNING

    def _fake_prerelease(pkg: str) -> str:
        if pkg == "yarl":
            return "1.18.0rc1"
        return real_version(pkg)

    monkeypatch.setattr(importlib_metadata, "version", _fake_prerelease)
    rep_pre = run_local_diagnostics(cwd=d)
    assert {c.id: c for c in rep_pre.checks}["runtime_dependencies"].severity == DiagnosticSeverity.WARNING


@pytest.mark.unit
def test_doctor_default_env_permissions_and_cache_schema_or_data_validation(tmp_path: Path) -> None:
    """Auto-discovered .env gets 0o600 checks; non-v1 schema_version and invalid rows fail."""
    env_dir = tmp_path / "env_only"
    env_dir.mkdir()
    dot_env = env_dir / ".env"
    dot_env.write_text("CTF_URL=https://ctf.example.com\nCTF_TOKEN=ctfd_tok_123456\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(dot_env, 0o644)
        rep_env = run_local_diagnostics(cwd=env_dir)
        assert {c.id: c for c in rep_env.checks}["filesystem_permissions"].severity == DiagnosticSeverity.WARNING

    # Non-v1 schema_version -> cache_compatibility FAIL
    ws_v2 = tmp_path / "ws_v2"
    _create_healthy_workspace(ws_v2)
    conn = sqlite3.connect(ws_v2 / "ctf_cache.db")
    try:
        conn.execute("UPDATE cache_meta SET value = '2' WHERE key = 'schema_version';")
        conn.commit()
    finally:
        conn.close()
    rep_v2 = run_local_diagnostics(cwd=ws_v2)
    assert rep_v2.exit_code == 1
    assert {c.id: c for c in rep_v2.checks}["cache_compatibility"].severity == DiagnosticSeverity.FAIL

    # Negative cached points -> cache_availability & cache_compatibility FAIL with invalid_data
    ws_bad_row = tmp_path / "ws_bad_row"
    _create_healthy_workspace(ws_bad_row)
    conn2 = sqlite3.connect(ws_bad_row / "ctf_cache.db")
    try:
        conn2.execute("UPDATE challenges SET value = -5;")
        conn2.commit()
    finally:
        conn2.close()
    rep_bad_row = run_local_diagnostics(cwd=ws_bad_row)
    by_bad = {c.id: c for c in rep_bad_row.checks}
    assert rep_bad_row.exit_code == 1
    assert by_bad["cache_availability"].severity == DiagnosticSeverity.FAIL
    assert by_bad["cache_availability"].details["status"] == "invalid_data"
    assert by_bad["cache_compatibility"].severity == DiagnosticSeverity.FAIL
