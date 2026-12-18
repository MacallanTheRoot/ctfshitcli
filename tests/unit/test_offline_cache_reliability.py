"""Unit tests for OfflineCache transactions, schema/input validation, identity, freshness, and resource bounds."""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from ctfshitcli.offline_cache import (
    CacheIdentityMismatchError,
    CacheLimits,
    CacheLockedError,
    CacheResourceLimitError,
    CacheValidationError,
    OfflineCache,
    cache_exists,
    canonical_event_origin,
    get_cache_path,
    inspect_cache,
)


def _sample_challenge(cid: int = 1, *, value: int = 100, solved: bool = False) -> dict:
    return {
        "id": cid,
        "name": f"Chal {cid}",
        "category": "web",
        "value": value,
        "description": "desc",
        "files": ["/files/a.zip"],
        "solved_by_me": solved,
    }


@pytest.mark.unit
def test_cache_transaction_rollback_and_close_never_publishes_uncommitted(tmp_path: Path) -> None:
    with OfflineCache(tmp_path) as cache:
        cache.replace_snapshot([_sample_challenge(1, solved=True)], solved_team_ids={1}, event_origin="https://a.example:443")

    # Partial failure during replace_snapshot rolls back and preserves prior valid cache
    with pytest.raises(CacheValidationError):
        with OfflineCache(tmp_path, expected_origin="https://a.example:443") as cache:
            cache.replace_snapshot(
                [_sample_challenge(2), {"id": True, "name": "BadBoolID"}],
                event_origin="https://a.example:443",
            )

    with OfflineCache(tmp_path, read_only=True) as cache:
        rows = cache.get_challenges()
        assert [r["id"] for r in rows] == [1]
        assert rows[0]["solved_by_me"] is True

    # Uncommitted manual transaction is rolled back on close() and on exception in context manager
    with pytest.raises(RuntimeError):
        with OfflineCache(tmp_path) as cache:
            assert cache._conn is not None
            cache._conn.execute("BEGIN IMMEDIATE;")
            cache._conn.execute("DELETE FROM challenges;")
            raise RuntimeError("boom")

    with OfflineCache(tmp_path, read_only=True) as cache:
        assert cache.count() == 1


@pytest.mark.unit
def test_cache_empty_snapshot_vs_missing_corrupt_and_invalid_schema(tmp_path: Path) -> None:
    # Missing cache does not create DB file
    assert inspect_cache(tmp_path).status == "missing"
    assert not get_cache_path(tmp_path).exists()
    assert not cache_exists(tmp_path)
    assert not get_cache_path(tmp_path).exists()

    # Valid empty full snapshot
    with OfflineCache(tmp_path) as cache:
        assert cache.replace_snapshot([], solved_team_ids=set(), event_origin="https://a.example:443") == 0
    assert inspect_cache(tmp_path).status == "empty"

    # Corrupt database is detected and NOT deleted
    corrupt_ws = tmp_path / "corrupt"
    corrupt_ws.mkdir()
    db_corrupt = get_cache_path(corrupt_ws)
    db_corrupt.write_bytes(b"not a sqlite database at all")
    insp_corrupt = inspect_cache(corrupt_ws)
    assert insp_corrupt.status == "corrupt"
    assert db_corrupt.exists()

    # Invalid schema is detected and NOT deleted
    bad_schema_ws = tmp_path / "badschema"
    bad_schema_ws.mkdir()
    conn = sqlite3.connect(get_cache_path(bad_schema_ws))
    conn.execute("CREATE TABLE other (x INTEGER);")
    conn.commit()
    conn.close()
    assert inspect_cache(bad_schema_ws).status == "corrupt"
    assert get_cache_path(bad_schema_ws).exists()


@pytest.mark.unit
def test_cache_legacy_compatibility_identity_and_mismatch(tmp_path: Path) -> None:
    # Simulate legacy DB without cache_meta table
    db_path = get_cache_path(tmp_path)
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE challenges (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT '',
            value INTEGER NOT NULL DEFAULT 0,
            description TEXT,
            files_json TEXT NOT NULL DEFAULT '[]',
            solved_by_me INTEGER NOT NULL DEFAULT 0,
            solved_by_team INTEGER NOT NULL DEFAULT 0,
            synced_at TEXT NOT NULL
        );
        """
    )
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO challenges VALUES (1, 'Legacy', 'misc', 0, '', '[]', 0, 1, ?);",
        (now,),
    )
    conn.commit()
    conn.close()

    insp = inspect_cache(tmp_path, expected_origin="https://event-a.example:443")
    assert insp.status == "ok"
    assert insp.metadata is not None
    assert insp.metadata.is_legacy is True
    assert insp.metadata.event_origin is None  # Never falsely assigns verified identity to legacy data

    with OfflineCache(tmp_path, read_only=True) as cache:
        rows = cache.get_challenges()
        assert len(rows) == 1
        assert rows[0]["value"] == 0
        assert rows[0]["solved_by_team"] is True

    # Event-scoped DB rejects conflicting event origin without erasing cache
    scoped_ws = tmp_path / "scoped"
    scoped_ws.mkdir()
    origin_a = canonical_event_origin("https://event-a.example/challenges")
    origin_b = canonical_event_origin("https://event-b.example")
    with OfflineCache(scoped_ws, expected_origin=origin_a) as cache:
        cache.replace_snapshot([_sample_challenge(1)], event_origin=origin_a, event_name="EventA")

    assert inspect_cache(scoped_ws, expected_origin=origin_b).status == "identity_mismatch"
    with pytest.raises(CacheIdentityMismatchError):
        with OfflineCache(scoped_ws, read_only=True, expected_origin=origin_b):
            pass
    assert inspect_cache(scoped_ws, expected_origin=origin_a).status == "ok"


@pytest.mark.unit
def test_cache_validation_duplicate_ids_zero_points_and_team_solve_semantics(tmp_path: Path) -> None:
    with OfflineCache(tmp_path) as cache:
        # Duplicate ID rejected
        with pytest.raises(CacheValidationError, match="Duplicate"):
            cache.replace_snapshot([_sample_challenge(1), _sample_challenge(1)])

        # Boolean solved_by_me rejected (no arbitrary truthy coercion)
        with pytest.raises(CacheValidationError, match="boolean"):
            cache.replace_snapshot([{"id": 1, "name": "A", "solved_by_me": "yes"}])

        # Zero-point challenge & unavailable team solves (None -> team_state="unavailable")
        cache.replace_snapshot([_sample_challenge(5, value=0, solved=False)], solved_team_ids=None)

    with OfflineCache(tmp_path, read_only=True) as cache:
        meta = cache.get_metadata()
        assert meta.team_state == "unavailable"
        rows = cache.get_challenges()
        assert rows[0]["value"] == 0
        assert rows[0]["solved_by_team"] is None

    # Available team solves -> then subsequent sync without team solves retains stale team solves
    with OfflineCache(tmp_path) as cache:
        cache.replace_snapshot([_sample_challenge(5, value=0, solved=False)], solved_team_ids={5})
    with OfflineCache(tmp_path, read_only=True) as cache:
        assert cache.get_metadata().team_state == "available"
        assert cache.get_challenges()[0]["solved_by_team"] is True

    with OfflineCache(tmp_path) as cache:
        cache.replace_snapshot([_sample_challenge(5, value=0, solved=False)], solved_team_ids=None)
    with OfflineCache(tmp_path, read_only=True) as cache:
        assert cache.get_metadata().team_state == "retained_stale"
        assert cache.get_challenges()[0]["solved_by_team"] is True


@pytest.mark.unit
def test_cache_staleness_and_corrupt_stored_fields(tmp_path: Path) -> None:
    with OfflineCache(tmp_path) as cache:
        cache.replace_snapshot([_sample_challenge(1)])
        assert cache._conn is not None
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        cache._conn.execute("BEGIN IMMEDIATE;")
        cache._conn.execute("UPDATE cache_meta SET value = ? WHERE key = 'last_sync_at';", (old_ts,))
        cache._conn.execute("COMMIT;")

    insp = inspect_cache(tmp_path, limits=CacheLimits(stale_after_seconds=60))
    assert insp.status == "ok"
    assert insp.metadata is not None and insp.metadata.is_stale is True

    # Invalid stored files_json detected on read
    with OfflineCache(tmp_path) as cache:
        assert cache._conn is not None
        cache._conn.execute("BEGIN IMMEDIATE;")
        cache._conn.execute("UPDATE challenges SET files_json = '{not-json' WHERE id = 1;")
        cache._conn.execute("COMMIT;")

    with OfflineCache(tmp_path, read_only=True) as cache:
        with pytest.raises(CacheValidationError, match="malformed files_json"):
            cache.get_challenges()


@pytest.mark.unit
def test_cache_resource_limits_locking_and_filesystem_safety(tmp_path: Path) -> None:
    # Sync row limit, field byte limit, aggregate limit
    with OfflineCache(tmp_path, limits=CacheLimits(max_challenges_per_sync=2)) as cache:
        with pytest.raises(CacheResourceLimitError):
            cache.replace_snapshot([_sample_challenge(1), _sample_challenge(2), _sample_challenge(3)])

    with OfflineCache(tmp_path, limits=CacheLimits(max_name_bytes=5)) as cache:
        with pytest.raises(CacheResourceLimitError):
            cache.replace_snapshot([_sample_challenge(1)])

    with OfflineCache(tmp_path, limits=CacheLimits(max_sync_aggregate_bytes=120)) as cache:
        with pytest.raises(CacheResourceLimitError):
            cache.replace_snapshot([_sample_challenge(1), _sample_challenge(2)])

    # Result row limit on read
    with OfflineCache(tmp_path) as cache:
        cache.replace_snapshot([_sample_challenge(1), _sample_challenge(2), _sample_challenge(3)])

    with OfflineCache(tmp_path, read_only=True, limits=CacheLimits(max_result_rows=2)) as cache:
        with pytest.raises(CacheResourceLimitError, match="row limit"):
            cache.get_challenges()

    # Database locking reported accurately
    locker = sqlite3.connect(get_cache_path(tmp_path), isolation_level=None)
    locker.execute("BEGIN EXCLUSIVE;")
    try:
        with pytest.raises(CacheLockedError):
            with OfflineCache(tmp_path, limits=CacheLimits(busy_timeout_ms=20)) as cache:
                cache.replace_snapshot([_sample_challenge(1)])
    finally:
        locker.execute("ROLLBACK;")
        locker.close()

    # Symlink, hardlink, and FIFO rejection
    if os.name == "posix":
        sym_ws = tmp_path / "sym"
        sym_ws.mkdir()
        get_cache_path(sym_ws).symlink_to(get_cache_path(tmp_path))
        assert inspect_cache(sym_ws).status == "unsafe_path"

        hl_ws = tmp_path / "hardlink"
        hl_ws.mkdir()
        os.link(get_cache_path(tmp_path), get_cache_path(hl_ws))
        assert inspect_cache(hl_ws).status == "unsafe_path"

        fifo_ws = tmp_path / "fifo"
        fifo_ws.mkdir()
        os.mkfifo(get_cache_path(fifo_ws))
        assert inspect_cache(fifo_ws).status == "unsafe_path"


@pytest.mark.unit
def test_cache_limits_validation_readonly_guards_and_query_budgets(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="positive integer"):
        CacheLimits(max_result_rows=0)
    with pytest.raises(ValueError, match="positive integer"):
        CacheLimits(max_cached_challenges=True)  # type: ignore[arg-type]

    with OfflineCache(tmp_path) as cache:
        cache.replace_snapshot([_sample_challenge(1), _sample_challenge(2)], solved_team_ids={1})
        with pytest.raises(CacheValidationError):
            cache.upsert_challenges([{"name": "no-id"}], strict=True)
        with pytest.raises(CacheValidationError):
            cache.upsert_challenges(["not-a-dict"])  # type: ignore[list-item]
        with pytest.raises(CacheValidationError):
            cache.upsert_challenges([_sample_challenge(3)], solved_team_ids="bad")  # type: ignore[arg-type]
        with pytest.raises(CacheValidationError):
            cache.upsert_challenges([{"id": 3, "name": "BadFiles", "files": "not-a-list"}])
        with pytest.raises(CacheResourceLimitError):
            cache.upsert_challenges([{"id": 3, "name": "TooMany", "files": ["a"] * 201}])

    # Read-only mode rejects write operations
    with OfflineCache(tmp_path, read_only=True) as ro:
        with pytest.raises(PermissionError):
            ro.upsert_challenges([_sample_challenge(3)])
        with pytest.raises(PermissionError):
            ro.clear()

    # max_cached_challenges & max_result_bytes & max_db_storage_bytes
    with OfflineCache(tmp_path, limits=CacheLimits(max_cached_challenges=2)) as cache:
        with pytest.raises(CacheResourceLimitError, match="max_cached_challenges"):
            cache.replace_snapshot([_sample_challenge(1), _sample_challenge(2), _sample_challenge(3)])

    with OfflineCache(tmp_path, read_only=True, limits=CacheLimits(max_result_bytes=100)) as cache:
        with pytest.raises(CacheResourceLimitError, match="byte limit"):
            cache.get_challenges()

    assert inspect_cache(tmp_path, limits=CacheLimits(max_db_storage_bytes=10)).status == "oversized"

    # Stored invalid solved flag and timestamp
    with OfflineCache(tmp_path) as cache:
        assert cache._conn is not None
        cache._conn.execute("BEGIN IMMEDIATE;")
        cache._conn.execute("UPDATE challenges SET solved_by_me = 9 WHERE id = 1;")
        cache._conn.execute("COMMIT;")
    with OfflineCache(tmp_path, read_only=True) as cache:
        with pytest.raises(CacheValidationError, match="solved flag"):
            cache.get_challenges()

    with OfflineCache(tmp_path) as cache:
        assert cache._conn is not None
        cache._conn.execute("BEGIN IMMEDIATE;")
        cache._conn.execute("UPDATE challenges SET solved_by_me = 1, synced_at = 'bad-ts' WHERE id = 1;")
        cache._conn.execute("COMMIT;")
    with OfflineCache(tmp_path, read_only=True) as cache:
        with pytest.raises(CacheValidationError, match="synced_at"):
            cache.get_challenges()


@pytest.mark.unit
def test_cache_concurrent_create_preserves_other_cache_and_enforces_wal_storage_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Concurrent creation before connect must NOT be unlinked on identity mismatch (4903186855)
    race_ws = tmp_path / "race"
    race_ws.mkdir()
    with OfflineCache(race_ws) as seed:
        seed.replace_snapshot([_sample_challenge(1)], event_origin="https://event-b.example:443")

    real_lexists = os.path.lexists
    db_path = get_cache_path(race_ws)

    def _stale_absent(p: object) -> bool:
        if Path(str(p)) == db_path:
            return False
        return real_lexists(p)  # type: ignore[arg-type]

    monkeypatch.setattr("ctfshitcli.offline_cache.os.path.lexists", _stale_absent)
    with pytest.raises(CacheIdentityMismatchError):
        with OfflineCache(race_ws, expected_origin="https://event-a.example:443"):
            pass
    monkeypatch.undo()
    assert db_path.exists()
    assert inspect_cache(race_ws, expected_origin="https://event-b.example:443").status == "ok"

    # 2. Storage cap enforced during snapshot writes even with a pinned WAL reader (4903186860)
    wal_ws = tmp_path / "wal_cap"
    wal_ws.mkdir()
    small_limits = CacheLimits(max_db_storage_bytes=80_000)
    big_desc = "X" * 4_000
    with OfflineCache(wal_ws, limits=small_limits) as cache:
        cache.replace_snapshot(
            [{"id": i, "name": f"C{i}", "category": "web", "value": 100, "description": big_desc, "files": [], "solved_by_me": False} for i in range(1, 3)]
        )

    # Hold an open read transaction to pin WAL frames
    reader = sqlite3.connect(get_cache_path(wal_ws), isolation_level=None)
    reader.execute("BEGIN;")
    reader.execute("SELECT COUNT(*) FROM challenges;").fetchone()
    try:
        with OfflineCache(wal_ws, limits=small_limits) as cache:
            with pytest.raises(CacheResourceLimitError, match="storage limit"):
                cache.replace_snapshot(
                    [{"id": i, "name": f"N{i}", "category": "web", "value": 100, "description": big_desc, "files": [], "solved_by_me": False} for i in range(10, 18)]
                )
    finally:
        reader.execute("ROLLBACK;")
        reader.close()


def test_get_challenges_with_metadata_reads_single_snapshot(tmp_path: Path) -> None:
    """Concurrent sync commit between row read and metadata read must not produce a torn snapshot (4903462304)."""
    ws = tmp_path / "snapshot_ws"
    ws.mkdir()
    with OfflineCache(ws) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "Alpha", "category": "web", "value": 100, "solved_by_me": False}],
            solved_team_ids=None,
        )

    with OfflineCache(ws, read_only=True) as ro_cache:
        orig_get_meta = ro_cache.get_metadata
        synced = False

        def _interleaved_get_meta() -> Any:
            nonlocal synced
            if not synced:
                synced = True
                with OfflineCache(ws) as writer:
                    writer.replace_snapshot(
                        [{"id": 1, "name": "Alpha", "category": "web", "value": 100, "solved_by_me": False}],
                        solved_team_ids={1},
                    )
            return orig_get_meta()

        ro_cache.get_metadata = _interleaved_get_meta  # type: ignore[method-assign]
        rows, meta = ro_cache.get_challenges_with_metadata()

    assert len(rows) == 1
    assert rows[0]["solved_by_team"] is None
    assert meta.team_state == "unavailable"


@pytest.mark.unit
def test_cache_residual_snapshot_origin_steps_unicode_utf8_and_cursor_cleanup(tmp_path: Path) -> None:
    """
    PR #9 residual cache findings:
    - 4905335716: Snapshot event_origin mismatch checked inside get_challenges_with_metadata().
    - 4905335718: Query step budgets below 1000 are honored.
    - 4905335720: Lone surrogate in files_json raises CacheValidationError.
    - 4905335723: Invalid UTF-8 column bytes in SQLite raise CacheCorruptError.
    - 4905335727: Cursor closed cleanly on early validation failure without pinning WAL.
    """
    # 1. 4905335716: Snapshot origin changed after open()
    ws_origin = tmp_path / "ws_origin"
    ws_origin.mkdir()
    with OfflineCache(ws_origin) as cache:
        cache.replace_snapshot([_sample_challenge(1)], event_origin="https://event-a.example:443")

    with OfflineCache(ws_origin, read_only=True, expected_origin="https://event-a.example:443") as ro_cache:
        with OfflineCache(ws_origin) as writer:
            assert writer._conn is not None
            writer._conn.execute("BEGIN IMMEDIATE;")
            writer._conn.execute(
                "UPDATE cache_meta SET value = 'https://event-b.example:443' WHERE key = 'event_origin';"
            )
            writer._conn.execute("COMMIT;")
        with pytest.raises(CacheIdentityMismatchError):
            ro_cache.get_challenges_with_metadata()

    # 2. 4905335718: Small query step budget (e.g. max_query_steps=5) interrupts 1-row query
    with OfflineCache(ws_origin, read_only=True, limits=CacheLimits(max_query_steps=5)) as ro_small:
        with pytest.raises(CacheResourceLimitError, match="step limit"):
            ro_small.get_challenges()

    # 3. 4905335720: Invalid Unicode surrogate in files_json -> CacheValidationError
    ws_surr = tmp_path / "ws_surr"
    ws_surr.mkdir()
    with OfflineCache(ws_surr) as cache:
        cache.replace_snapshot([_sample_challenge(1)])
        assert cache._conn is not None
        cache._conn.execute("BEGIN IMMEDIATE;")
        cache._conn.execute("UPDATE challenges SET files_json = '[\"\\ud800\"]' WHERE id = 1;")
        cache._conn.execute("COMMIT;")

    with OfflineCache(ws_surr, read_only=True) as ro_surr:
        with pytest.raises(CacheValidationError, match="invalid Unicode"):
            ro_surr.get_challenges()

    # 4. 4905335723: Raw invalid UTF-8 bytes in SQLite text column -> CacheCorruptError
    ws_utf8 = tmp_path / "ws_utf8"
    ws_utf8.mkdir()
    with OfflineCache(ws_utf8) as cache:
        cache.replace_snapshot([_sample_challenge(1)])
        assert cache._conn is not None
        cache._conn.execute("BEGIN IMMEDIATE;")
        cache._conn.execute("UPDATE challenges SET name = CAST(X'FFFE' AS TEXT) WHERE id = 1;")
        cache._conn.execute("COMMIT;")

    from ctfshitcli.offline_cache import CacheCorruptError

    with OfflineCache(ws_utf8, read_only=True) as ro_utf8:
        with pytest.raises(CacheCorruptError, match="corrupt"):
            ro_utf8.get_challenges()

    # 5. 4905335727: Cursor closed on early validation failure (progress handler also cleared)
    ws_cur = tmp_path / "ws_cur"
    ws_cur.mkdir()
    with OfflineCache(ws_cur) as cache:
        cache.replace_snapshot([_sample_challenge(1), _sample_challenge(2)])
        assert cache._conn is not None
        cache._conn.execute("BEGIN IMMEDIATE;")
        cache._conn.execute("UPDATE challenges SET files_json = '{bad' WHERE id = 1;")
        cache._conn.execute("COMMIT;")

    with OfflineCache(ws_cur, read_only=True) as ro_cur:
        with pytest.raises(CacheValidationError):
            ro_cur.get_challenges()
        # Connection remains usable and clean after early cursor termination
        assert ro_cur.count() == 2


def test_read_only_cache_reports_unavailable_private_temp_storage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli import offline_cache

    with OfflineCache(tmp_path):
        pass
    db = tmp_path / offline_cache.CACHE_DB_FILENAME
    original = db.read_bytes()
    initial_paths = set(tmp_path.iterdir())

    def unavailable(**kwargs: object) -> None:
        raise PermissionError("Synthetic temporary directory unavailable")

    monkeypatch.setattr(offline_cache.tempfile, "TemporaryDirectory", unavailable)
    with pytest.raises(OSError, match="writable temporary storage"):
        with OfflineCache(tmp_path, read_only=True):
            pytest.fail("read-only cache opened without private storage")

    inspection = offline_cache.inspect_cache(tmp_path)
    assert inspection.status == "unsafe_path"
    assert inspection.error is not None and "writable temporary storage" in inspection.error
    assert not offline_cache.cache_exists(tmp_path)
    assert set(tmp_path.iterdir()) == initial_paths
    assert db.read_bytes() == original
