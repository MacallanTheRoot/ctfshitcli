"""Unit tests for the read-only local workspace status service (`T6.2` / `ctf status`)."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest

from ctfshitcli.models import WorkspaceStatusLimits
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.services.status import collect_workspace_status
from ctfshitcli.workspace_manager import add_challenge, init_workspace


@pytest.mark.unit
def test_status_empty_workspace_and_missing_cache(tmp_path: Path) -> None:
    """Empty workspace reports 0 local challenges, missing cache warning, and exit 0."""
    ws = tmp_path / "empty_ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_tok_status_1", "EmptyCTF")

    report = collect_workspace_status(cwd=ws)

    assert report.exit_code == 0
    assert report.status == "warning"
    assert report.workspace_found is True
    assert report.workspace_root == ws.resolve()
    assert report.config_available is True
    assert report.config_valid is True
    assert report.event_name == "EmptyCTF"
    assert report.event_origin == "https://ctf.example.com:443"
    assert report.local_challenges_total == 0
    assert report.local_challenges_solved == 0
    assert report.local_challenges_unsolved == 0
    assert report.cache_available is False
    assert report.cache_status == "missing"
    assert not (ws / "ctf_client.log").exists()
    assert not (ws / "ctf_cache.db").exists()


@pytest.mark.unit
def test_status_distinguishes_local_vs_cached_counts_and_hides_flags(tmp_path: Path) -> None:
    """Local counts and cached counts remain distinct and flag secrets never appear."""
    ws = tmp_path / "full_ws"
    ws.mkdir()
    origin_url = "https://ctf.example.com"
    init_workspace(ws, origin_url, "ctfd_canary_tok_xyz987", "StatusCTF")

    # 2 local challenges (1 solved via flag, 1 unsolved)
    c1 = add_challenge("web/sqli", challenge_id=10, points=100, workspace_root=ws)
    meta1 = json.loads((c1["root"] / ".challenge.json").read_text(encoding="utf-8"))
    meta1["solved"] = True
    meta1["flag"] = "flag{CANARY_LOCAL_FLAG_DO_NOT_LEAK}"
    (c1["root"] / ".challenge.json").write_text(json.dumps(meta1), encoding="utf-8")

    add_challenge("pwn/bof", challenge_id=20, points=200, workspace_root=ws)

    # 3 cached challenges (distinct from 2 local challenges)
    with OfflineCache(ws, expected_origin=canonical_event_origin(origin_url)) as cache:
        cache.replace_snapshot(
            [
                {"id": 10, "name": "sqli", "category": "web", "value": 100, "solved_by_me": True},
                {"id": 20, "name": "bof", "category": "pwn", "value": 200, "solved_by_me": False},
                {"id": 30, "name": "rsa", "category": "crypto", "value": 300, "solved_by_me": True},
            ],
            solved_team_ids={10, 30},
            event_origin=canonical_event_origin(origin_url),
            event_name="StatusCTF",
        )

    db_bytes_before = (ws / "ctf_cache.db").read_bytes()
    report = collect_workspace_status(cwd=c1["root"])

    assert report.exit_code == 0
    assert report.status == "ok"
    assert report.current_challenge_relpath == "web/sqli"
    assert report.current_challenge_id == 10
    assert report.current_challenge_name == "sqli"
    assert report.local_challenges_total == 2
    assert report.local_challenges_solved == 1
    assert report.local_challenges_unsolved == 1
    assert report.cache_available is True
    assert report.cache_challenges_total == 3
    assert report.cache_challenges_solved == 2
    assert report.cache_earned_points == 400
    assert report.cache_total_points == 600
    assert report.cache_team_state == "available"
    assert (ws / "ctf_cache.db").read_bytes() == db_bytes_before
    wal_path = ws / "ctf_cache.db-wal"
    if wal_path.exists():
        assert wal_path.stat().st_size == 0
    assert not (ws / "ctf_client.log").exists()

    raw_repr = repr(report)
    assert "CANARY_LOCAL_FLAG_DO_NOT_LEAK" not in raw_repr
    assert "ctfd_canary_tok_xyz987" not in raw_repr


@pytest.mark.unit
def test_status_malformed_metadata_and_resource_bounds(tmp_path: Path) -> None:
    """Malformed metadata is counted without mutating bytes; limits set partial status."""
    ws = tmp_path / "bounded_ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_tok_123456", "BoundCTF")

    add_challenge("web/good", challenge_id=1, points=100, workspace_root=ws)
    bad_dir = ws / "web" / "bad"
    bad_dir.mkdir(parents=True)
    bad_meta = bad_dir / ".challenge.json"
    bad_bytes = b"{corrupt-meta"
    bad_meta.write_bytes(bad_bytes)

    rep_partial = collect_workspace_status(cwd=ws)
    assert rep_partial.exit_code == 0
    assert rep_partial.status == "partial"
    assert rep_partial.local_challenges_total == 1
    assert rep_partial.local_metadata_errors == 1
    assert bad_meta.read_bytes() == bad_bytes

    # Resource bound truncation (max_discovered_metadata_files=1)
    add_challenge("crypto/caesar", challenge_id=2, points=150, workspace_root=ws)
    rep_trunc = collect_workspace_status(
        cwd=ws,
        limits=WorkspaceStatusLimits(max_discovered_metadata_files=1),
    )
    assert rep_trunc.exit_code == 0
    assert rep_trunc.status == "partial"
    assert rep_trunc.local_scan_truncated is True
    assert rep_trunc.local_challenges_total is not None
    assert rep_trunc.local_challenges_total <= 1


@pytest.mark.unit
def test_status_stale_legacy_and_mismatched_cache_and_bad_config(tmp_path: Path) -> None:
    """Legacy/stale caches warn; identity_mismatch, corrupt cache, and bad config fail closed."""
    # Legacy cache
    ws_leg = tmp_path / "ws_leg"
    ws_leg.mkdir()
    init_workspace(ws_leg, "https://ctf.example.com", "ctfd_tok_123456", "LegCTF")
    conn = sqlite3.connect(ws_leg / "ctf_cache.db")
    try:
        conn.execute(
            "CREATE TABLE challenges (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL DEFAULT '', "
            "value INTEGER NOT NULL DEFAULT 0, description TEXT, files_json TEXT NOT NULL DEFAULT '[]', "
            "solved_by_me INTEGER NOT NULL DEFAULT 0, solved_by_team INTEGER NOT NULL DEFAULT 0, synced_at TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO challenges (id, name, category, value, solved_by_me, synced_at) "
            "VALUES (1, 'old', 'misc', 50, 1, '2024-01-01T00:00:00+00:00')"
        )
        conn.commit()
    finally:
        conn.close()

    db_leg_before = (ws_leg / "ctf_cache.db").read_bytes()
    rep_leg = collect_workspace_status(cwd=ws_leg)
    assert rep_leg.exit_code == 0
    assert rep_leg.status == "warning"
    assert rep_leg.cache_is_legacy is True
    assert rep_leg.cache_is_stale is True
    assert rep_leg.cache_event_origin is None
    assert rep_leg.cache_challenges_total == 1
    assert rep_leg.cache_challenges_solved == 1
    assert (ws_leg / "ctf_cache.db").read_bytes() == db_leg_before
    for suffix in ("-wal", "-shm", "-journal"):
        assert not (ws_leg / f"ctf_cache.db{suffix}").exists()

    # Identity mismatch -> exit 1
    ws_mis = tmp_path / "ws_mis"
    ws_mis.mkdir()
    init_workspace(ws_mis, "https://event-a.example.com", "ctfd_tok_123456", "EventA")
    with OfflineCache(ws_mis, expected_origin="https://event-a.example.com:443") as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "c", "category": "web", "value": 10, "solved_by_me": False}],
            event_origin="https://event-a.example.com:443",
            event_name="EventA",
        )
    cfg = json.loads((ws_mis / ".ctf_config.json").read_text(encoding="utf-8"))
    cfg["ctf_url"] = "https://event-b.example.com"
    (ws_mis / ".ctf_config.json").write_text(json.dumps(cfg), encoding="utf-8")

    rep_mis = collect_workspace_status(cwd=ws_mis)
    assert rep_mis.exit_code == 1
    assert rep_mis.status == "error"
    assert rep_mis.cache_status == "identity_mismatch"
    assert rep_mis.cache_available is False

    # Missing explicit --env -> exit 1
    rep_env = collect_workspace_status(cwd=ws_leg, env_path=tmp_path / "missing.env")
    assert rep_env.exit_code == 1
    assert rep_env.status == "error"
    assert rep_env.config_source == "invalid"


@pytest.mark.unit
def test_status_limits_rejects_bool_and_non_positive() -> None:
    """WorkspaceStatusLimits rejects booleans and non-positive integers."""
    with pytest.raises(ValueError, match="positive integer"):
        WorkspaceStatusLimits(max_visited_entries=0)
    with pytest.raises(ValueError, match="positive integer"):
        WorkspaceStatusLimits(max_traversal_depth=True)  # type: ignore[arg-type]
    if hasattr(os, "geteuid"):
        assert WorkspaceStatusLimits().max_meta_bytes == 1 * 1024 * 1024


@pytest.mark.unit
def test_status_coderabbit_scanner_config_and_cache_regressions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify notes/ scanning, depth-cutoff continuation, entry bounds, config parity, and invalid_data."""
    ws = tmp_path / "ws_scan"
    ws.mkdir()
    init_workspace(ws, "https://ws.example.com", "ctfd_tok_123456", "WsEvent")

    # 1. Challenges created under notes/ are counted; deep subtree doesn't abort sibling branch
    add_challenge("notes/example", challenge_id=1, points=50, workspace_root=ws)
    add_challenge("web/sibling", challenge_id=2, points=100, workspace_root=ws)
    deep_dir = ws / "a" / "b" / "c"
    deep_dir.mkdir(parents=True)
    (deep_dir / ".challenge.json").write_text(
        json.dumps({"id": 3, "name": "deep", "category": "a", "solved": False}),
        encoding="utf-8",
    )

    rep_depth = collect_workspace_status(cwd=ws, limits=WorkspaceStatusLimits(max_traversal_depth=2))
    assert rep_depth.local_scan_truncated is True
    assert rep_depth.local_challenges_total == 2  # notes/example + web/sibling both counted

    # Bounded entry limit stops scan cleanly
    rep_entries = collect_workspace_status(cwd=ws, limits=WorkspaceStatusLimits(max_visited_entries=2))
    assert rep_entries.local_scan_truncated is True

    # 2. Invalid api_timeout: 0 marks config_valid=False
    cfg_path = ws / ".ctf_config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["api_timeout"] = 0
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    rep_bad_cfg = collect_workspace_status(cwd=ws)
    assert rep_bad_cfg.exit_code == 1
    assert rep_bad_cfg.config_valid is False

    # 3. --env supplies event_name and event_origin together
    cfg["api_timeout"] = 15
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    env_b = tmp_path / "b.env"
    env_b.write_text("CTF_URL=https://envb.example.com\nCTF_NAME=EnvB\n", encoding="utf-8")
    rep_env = collect_workspace_status(cwd=ws, env_path=env_b)
    assert rep_env.event_origin == "https://envb.example.com:443"
    assert rep_env.event_name == "EnvB"

    # 4. Fallback .env resolves relative to requested cwd, not process cwd
    ws_nourl = tmp_path / "ws_nourl"
    ws_nourl.mkdir()
    (ws_nourl / ".ctf_config.json").write_text(json.dumps({"ctf_name": "NoUrl"}), encoding="utf-8")
    (ws_nourl / ".env").write_text("CTF_URL=https://target-cwd.example.com\n", encoding="utf-8")
    other_cwd = tmp_path / "other"
    other_cwd.mkdir()
    (other_cwd / ".env").write_text("CTF_URL=https://wrong-proc-cwd.example.com\n", encoding="utf-8")
    monkeypatch.chdir(other_cwd)
    rep_cwd_env = collect_workspace_status(cwd=ws_nourl)
    assert rep_cwd_env.event_origin == "https://target-cwd.example.com:443"

    # 5. Negative cached points -> cache_status == "invalid_data"; schema v2 -> "invalid_schema"
    with OfflineCache(ws, expected_origin="https://ws.example.com:443") as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "c", "category": "web", "value": 10, "solved_by_me": False}],
            event_origin="https://ws.example.com:443",
            event_name="WsEvent",
        )
    conn = sqlite3.connect(ws / "ctf_cache.db")
    try:
        conn.execute("UPDATE challenges SET value = -1;")
        conn.commit()
    finally:
        conn.close()
    rep_bad_data = collect_workspace_status(cwd=ws)
    assert rep_bad_data.exit_code == 1
    assert rep_bad_data.cache_status == "invalid_data"

    conn = sqlite3.connect(ws / "ctf_cache.db")
    try:
        conn.execute("UPDATE challenges SET value = 10;")
        conn.execute("UPDATE cache_meta SET value = '2' WHERE key = 'schema_version';")
        conn.commit()
    finally:
        conn.close()
    rep_v2 = collect_workspace_status(cwd=ws)
    assert rep_v2.exit_code == 1
    assert rep_v2.cache_status == "invalid_schema"
