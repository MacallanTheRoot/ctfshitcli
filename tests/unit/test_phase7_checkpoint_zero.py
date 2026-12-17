"""Unit regression tests for Phase 7 Checkpoint Zero findings and SQLite read-only reconciliation."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
from pathlib import Path
from typing import Dict

import pytest
from rich.console import Console

from ctfshitcli import ui_renderer
from ctfshitcli.i18n import language_context, validate_catalogue_completeness
from ctfshitcli.models import OfflineChallengeListResult
from ctfshitcli.offline_cache import (
    CacheLockedError,
    OfflineCache,
    canonical_event_origin,
    get_cache_path,
    inspect_cache,
)
from ctfshitcli.services import browser as browser_mod
from ctfshitcli.services.browser import (
    BrowserLimits,
    build_local_challenge_detail,
    run_interactive_browser,
)
from ctfshitcli.services.challenges import list_challenges_offline
from ctfshitcli.services.diagnostics import run_local_diagnostics
from ctfshitcli.services.status import collect_workspace_status
from ctfshitcli.workspace_manager import add_challenge, init_workspace


def _snapshot_tree(root: Path) -> Dict[str, str]:
    snap: Dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        if p.is_file():
            snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        elif p.is_dir():
            snap[rel + "/"] = "dir"
    return snap


@pytest.mark.unit
def test_4950236349_omitted_category_preserves_misc_lookup_through_real_sqlite_cache(
    tmp_path: Path,
) -> None:
    """Real OfflineCache serialization/deserialization preserves misc/ and challenge/ directory lookup."""
    ws = tmp_path / "ws_cache_cat"
    ws.mkdir()
    url = "https://ctf.example.com"
    origin = canonical_event_origin(url)
    init_workspace(ws, url, "ctfd_CANARY_CAT_1234", "CatCTF")

    # Challenge 1: explicit empty category -> scaffolded under challenge/alpha
    add_challenge("challenge/alpha", challenge_id=1, points=100, workspace_root=ws)
    # Challenge 2: omitted API category -> pull_all_challenges scaffolds under misc/beta
    add_challenge("misc/beta", challenge_id=2, points=200, workspace_root=ws)
    # Challenge 3 & 4: same name "Gamma", one under challenge/gamma (id=3), one under misc/gamma (id=4)
    add_challenge("challenge/gamma", challenge_id=3, points=150, workspace_root=ws)
    add_challenge("misc/gamma", challenge_id=4, points=250, workspace_root=ws)

    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [
                {"id": 1, "name": "Alpha", "category": "", "value": 100, "solved_by_me": False},
                {"id": 2, "name": "Beta", "value": 200, "solved_by_me": False},
                {"id": 3, "name": "Gamma", "category": "", "value": 150, "solved_by_me": False},
                {"id": 4, "name": "Gamma", "value": 250, "solved_by_me": False},
            ],
            event_origin=origin,
            event_name="CatCTF",
        )

    listed = list_challenges_offline(workspace_root=ws, expected_origin=origin)
    assert listed.status == "ok"
    by_id = {int(ch["id"]): ch for ch in listed.challenges}

    d1 = build_local_challenge_detail(by_id[1], workspace_root=ws, result=listed)
    assert d1.local_dir_relpath == "challenge/alpha"
    assert d1.local_dir_exists is True
    assert d1.local_dir_status == "present"

    d2 = build_local_challenge_detail(by_id[2], workspace_root=ws, result=listed)
    assert d2.local_dir_relpath == "misc/beta"
    assert d2.local_dir_exists is True
    assert d2.local_dir_status == "present"

    d3 = build_local_challenge_detail(by_id[3], workspace_root=ws, result=listed)
    assert d3.local_dir_relpath == "challenge/gamma"
    assert d3.local_dir_exists is True
    assert d3.local_dir_status == "present"

    d4 = build_local_challenge_detail(by_id[4], workspace_root=ws, result=listed)
    assert d4.local_dir_relpath == "misc/gamma"
    assert d4.local_dir_exists is True
    assert d4.local_dir_status == "present"


@pytest.mark.unit
def test_browser_slug_collision_and_unverified_dir_display_without_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Slug collision reports ID mismatch honestly; unverified dir reports unverified; zero writes or leaks."""
    ws = tmp_path / "ws_collision"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_CANARY_COL_999", "CollisionCTF")

    # Challenge A (id=1) owns web/alpha with a secret flag in .challenge.json
    c1 = add_challenge("web/alpha", challenge_id=1, points=100, workspace_root=ws)
    meta1 = json.loads((c1["root"] / ".challenge.json").read_text(encoding="utf-8"))
    meta1["solved"] = True
    meta1["flag"] = "flag{CANARY_COLLISION_SECRET_FLAG}"
    (c1["root"] / ".challenge.json").write_text(json.dumps(meta1), encoding="utf-8")

    # Directory without .challenge.json -> unverified
    unverified_dir = ws / "crypto" / "mystery"
    unverified_dir.mkdir(parents=True)

    before_snap = _snapshot_tree(ws)
    res = OfflineChallengeListResult(
        status="ok",
        challenges=(
            {"id": 2, "name": "Alpha!", "category": "web", "value": 200, "solved_by_me": False},
            {"id": 3, "name": "Mystery", "category": "crypto", "value": 300, "solved_by_me": False},
        ),
    )

    d_conflict = build_local_challenge_detail(res.challenges[0], workspace_root=ws, result=res)
    assert d_conflict.local_dir_relpath == "web/alpha"
    assert d_conflict.local_dir_exists is False
    assert d_conflict.local_dir_status == "id_mismatch"
    assert d_conflict.local_dir_conflict_id == 1

    d_unverified = build_local_challenge_detail(res.challenges[1], workspace_root=ws, result=res)
    assert d_unverified.local_dir_relpath == "crypto/mystery"
    assert d_unverified.local_dir_exists is True
    assert d_unverified.local_dir_status == "unverified"
    assert d_unverified.local_dir_conflict_id is None

    buf = io.StringIO()
    test_console = Console(file=buf, force_terminal=False, width=100, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", test_console)
    monkeypatch.setattr(browser_mod, "console", test_console)

    browser_mod._render_detail_view(d_conflict)
    browser_mod._render_detail_view(d_unverified)
    with language_context("tr"):
        browser_mod._render_detail_view(d_conflict)
        browser_mod._render_detail_view(d_unverified)

    out = buf.getvalue()
    assert "occupied by challenge #1" in out
    assert "path exists; metadata ID unverified" in out
    assert "#1 numaralı soru tarafından kullanılıyor" in out
    assert "üstveri ID doğrulanamadı" in out
    assert "CANARY_COLLISION_SECRET_FLAG" not in out
    assert _snapshot_tree(ws) == before_snap
    assert validate_catalogue_completeness() == ()


@pytest.mark.unit
@pytest.mark.parametrize("stage", ["is_tty", "truncation_warning", "cache_notes", "categories", "render"])
def test_4950236364_keyboard_interrupt_during_session_setup_returns_130(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
) -> None:
    """KeyboardInterrupt at any setup or render stage returns 130 cleanly."""
    ws = tmp_path / f"ws_ki_{stage}"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_CANARY_KI", "KICTF")

    buf = io.StringIO()
    test_console = Console(file=buf, force_terminal=False, width=90, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", test_console)
    monkeypatch.setattr(browser_mod, "console", test_console)

    res = OfflineChallengeListResult(
        status="ok",
        challenges=(
            {"id": 1, "name": "Alpha", "category": "web", "value": 100, "solved_by_me": False},
            {"id": 2, "name": "Beta", "category": "pwn", "value": 200, "solved_by_me": True},
        ),
    )

    def _raise_ki(*_args, **_kwargs):
        raise KeyboardInterrupt

    is_tty_arg: bool | None = True
    limits = BrowserLimits()
    if stage == "is_tty":
        is_tty_arg = None
        monkeypatch.setattr(browser_mod, "is_interactive_terminal", _raise_ki)
    elif stage == "truncation_warning":
        limits = BrowserLimits(max_browsable_records=1)
        monkeypatch.setattr(browser_mod, "render_warning", lambda title, msg: (_raise_ki() if "first 1" in msg else None))
        # Ensure the KeyboardInterrupt inside except handler doesn't re-trigger on browse.interrupted
        orig_warn = ui_renderer.render_warning

        def _warn_once(title: str, msg: str) -> None:
            if "browser limit" in msg:
                raise KeyboardInterrupt
            orig_warn(title, msg)

        monkeypatch.setattr(browser_mod, "render_warning", _warn_once)
    elif stage == "cache_notes":
        monkeypatch.setattr(browser_mod, "_format_browser_cache_notes", _raise_ki)
    elif stage == "categories":
        monkeypatch.setattr(browser_mod, "compute_local_category_breakdown", _raise_ki)
    elif stage == "render":
        monkeypatch.setattr(browser_mod, "_render_list_view", _raise_ki)

    rc = run_interactive_browser(
        res,
        workspace_root=ws,
        limits=limits,
        input_fn=lambda _p: "q",
        is_tty=is_tty_arg,
    )
    assert rc == 130


@pytest.mark.unit
def test_sqlite_readonly_0o555_wal_and_uncheckpointed_wal_fail_closed(tmp_path: Path) -> None:
    """Cleanly closed WAL DB in 0o555 dir succeeds without sidecars; non-empty uncheckpointed WAL fails closed."""
    if os.name != "posix":
        pytest.skip("POSIX 0o555 permissions test")

    ws = tmp_path / "ws_ro_wal"
    ws.mkdir()
    url = "https://ctf.example.com"
    origin = canonical_event_origin(url)
    init_workspace(ws, url, "ctfd_CANARY_RO_WAL", "ReadOnlyCTF")
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "Alpha", "category": "web", "value": 100, "solved_by_me": True}],
            event_origin=origin,
            event_name="ReadOnlyCTF",
        )

    db_path = get_cache_path(ws)
    for suffix in ("-wal", "-shm", "-journal"):
        assert not Path(f"{db_path}{suffix}").exists()
    db_sha_before = hashlib.sha256(db_path.read_bytes()).hexdigest()

    os.chmod(db_path, 0o444)
    os.chmod(ws, 0o555)
    try:
        insp = inspect_cache(ws, expected_origin=origin)
        assert insp.status == "ok"
        assert insp.metadata is not None and insp.metadata.row_count == 1

        listed = list_challenges_offline(workspace_root=ws, expected_origin=origin)
        assert listed.status == "ok"
        assert len(listed.challenges) == 1

        status_rep = collect_workspace_status(cwd=ws)
        assert status_rep.exit_code == 0
        assert status_rep.cache_status == "ok"

        diag_rep = run_local_diagnostics(cwd=ws)
        assert diag_rep.exit_code == 0

        for suffix in ("-wal", "-shm", "-journal"):
            assert not Path(f"{db_path}{suffix}").exists()
        assert hashlib.sha256(db_path.read_bytes()).hexdigest() == db_sha_before
    finally:
        os.chmod(ws, 0o755)
        os.chmod(db_path, 0o644)

    # Now simulate an uncheckpointed WAL file in a 0o555 directory (e.g. from another process/crash)
    ws_unckpt = tmp_path / "ws_unckpt"
    ws_unckpt.mkdir()
    init_workspace(ws_unckpt, url, "ctfd_CANARY_RO_WAL", "ReadOnlyCTF")
    db_unckpt = get_cache_path(ws_unckpt)
    writer = sqlite3.connect(db_path, isolation_level=None)
    try:
        writer.execute("PRAGMA wal_autocheckpoint = 0;")
        writer.execute("BEGIN IMMEDIATE;")
        writer.execute("UPDATE challenges SET value = 999 WHERE id = 1;")
        writer.execute("COMMIT;")
        wal_path = Path(f"{db_path}-wal")
        assert wal_path.exists() and wal_path.stat().st_size > 0
        db_unckpt.write_bytes(db_path.read_bytes())
        Path(f"{db_unckpt}-wal").write_bytes(wal_path.read_bytes())
    finally:
        writer.close()

    os.chmod(ws_unckpt, 0o555)
    try:
        with pytest.raises(CacheLockedError, match="uncheckpointed WAL"):
            with OfflineCache(ws_unckpt, read_only=True, expected_origin=origin):
                pass
        insp_locked = inspect_cache(ws_unckpt, expected_origin=origin)
        assert insp_locked.status == "locked"
    finally:
        os.chmod(ws_unckpt, 0o755)


def test_readonly_open_fails_closed_on_hot_rollback_journal(tmp_path: Path) -> None:
    ws = tmp_path / "ws_hot_journal"
    ws.mkdir()
    url = "https://ctf.example.com"
    init_workspace(ws, url, "ctfd_CANARY_HOT_JOURNAL", "JournalCTF")
    origin = canonical_event_origin(url)
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "Warmup", "category": "Misc", "value": 100, "solved_by_me": False}],
            solved_team_ids=set(),
            event_origin=origin,
            event_name="JournalCTF",
        )
    db_path = get_cache_path(ws)
    Path(f"{db_path}-journal").write_bytes(b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7" + b"\x00" * 512)
    os.chmod(ws, 0o555)
    try:
        with pytest.raises(CacheLockedError, match="rollback journal"):
            with OfflineCache(ws, read_only=True, expected_origin=origin):
                pass
    finally:
        os.chmod(ws, 0o755)


def test_readonly_open_wal_db_in_writable_dir_creates_no_sidecars(tmp_path: Path) -> None:
    ws = tmp_path / "ws_writable_ro"
    ws.mkdir()
    url = "https://ctf.example.com"
    init_workspace(ws, url, "ctfd_CANARY_WRITABLE_RO", "WritableROCTF")
    origin = canonical_event_origin(url)
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [{"id": 7, "name": "CleanRO", "category": "Web", "value": 150, "solved_by_me": True}],
            solved_team_ids={7},
            event_origin=origin,
            event_name="WritableROCTF",
        )
    db_path = get_cache_path(ws)
    for suffix in ("-wal", "-shm", "-journal"):
        assert not Path(f"{db_path}{suffix}").exists()

    cache_ro = OfflineCache(ws, read_only=True, expected_origin=origin)
    with cache_ro:
        rows = cache_ro.get_challenges()
        assert len(rows) == 1
        assert rows[0]["name"] == "CleanRO"
        for suffix in ("-wal", "-shm", "-journal"):
            assert not Path(f"{db_path}{suffix}").exists()
    assert cache_ro._temp_snapshot_dir is None



@pytest.mark.parametrize("sidecars", [(), ("-wal",), ("-shm",), ("-wal", "-shm")])
def test_readonly_wal_does_not_fall_back_to_source_sidecar_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sidecars: tuple[str, ...]
) -> None:
    from ctfshitcli import offline_cache

    with OfflineCache(tmp_path):
        pass
    db = get_cache_path(tmp_path)
    for suffix in sidecars:
        Path(f"{db}{suffix}").touch()

    def no_temp(*args: object, **kwargs: object) -> None:
        raise OSError("Temporary storage unavailable")

    monkeypatch.setattr(offline_cache.tempfile, "TemporaryDirectory", no_temp)
    before = _snapshot_tree(tmp_path)
    assert inspect_cache(tmp_path).status == ("locked" if sidecars else "unsafe_path")
    assert _snapshot_tree(tmp_path) == before


def test_readonly_filtered_rows_and_metadata_survive_snapshot_refresh(tmp_path: Path) -> None:
    origin = "https://ctf.example.com"
    with OfflineCache(tmp_path) as writer:
        writer.replace_snapshot(
            [{"id": 1, "name": "Old", "category": "Web", "value": 100}], event_origin=origin
        )

    with OfflineCache(tmp_path, read_only=True) as reader:
        conn = reader._require_open()
        with reader._read_transaction(conn):
            rows = reader._get_challenges_in_snapshot(conn, reader._read_meta_dict(conn), "Web")
            with OfflineCache(tmp_path) as writer:
                writer.replace_snapshot(
                    [{"id": 2, "name": "New", "category": "Web", "value": 200}], event_origin=origin
                )
            meta = reader._build_metadata(conn, reader._read_meta_dict(conn))
            assert rows[0]["name"] == "Old"
            assert meta.row_count == 1
        assert reader.get_challenges("Web")[0]["name"] == "New"


def test_readonly_legacy_persist_database_accepts_cold_journal(tmp_path: Path) -> None:
    origin = "https://ctf.example.com"
    with OfflineCache(tmp_path) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "Fixture", "category": "Web", "value": 100}], event_origin=origin
        )

    db = get_cache_path(tmp_path)
    conn = sqlite3.connect(db, isolation_level=None)
    try:
        assert conn.execute("PRAGMA journal_mode=PERSIST").fetchone()[0] == "persist"
        conn.execute("UPDATE challenges SET value = 200 WHERE id = 1")
    finally:
        conn.close()

    journal = Path(f"{db}-journal")
    assert journal.is_file() and journal.stat().st_size > 0
    before = _snapshot_tree(tmp_path)
    with OfflineCache(tmp_path, read_only=True) as cache:
        assert cache.get_challenges()[0]["value"] == 200
    assert _snapshot_tree(tmp_path) == before


def test_legacy_to_wal_transition_never_opens_source_for_sqlite_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    origin = "https://ctf.example.com"
    with OfflineCache(tmp_path) as writer:
        writer.replace_snapshot(
            [{"id": 1, "name": "Old", "category": "Web", "value": 100}], event_origin=origin
        )
    db = get_cache_path(tmp_path)
    conn = sqlite3.connect(db, isolation_level=None)
    try:
        assert conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete"
    finally:
        conn.close()

    copy_file = OfflineCache._copy_snapshot_file

    def switch_to_wal(cache: OfflineCache, source: Path, target: Path, expected: tuple[int, int, int, int, int]) -> bytes:
        header = copy_file(cache, source, target, expected)
        with OfflineCache(tmp_path):
            pass
        return header

    with monkeypatch.context() as patch:
        patch.setattr(OfflineCache, "_copy_snapshot_file", switch_to_wal)
        assert inspect_cache(tmp_path).status == "locked"

    assert inspect_cache(tmp_path).status == "ok"
    assert sorted(path.name for path in tmp_path.glob(f"{db.name}*")) == [db.name]
