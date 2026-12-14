"""Regression tests for Phase 5C OfflineCache single-open reads, UTF-8 validation, and legacy compat."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ctfshitcli.offline_cache import (
    CacheLimits,
    CacheResourceLimitError,
    CacheValidationError,
    OfflineCache,
    canonical_event_origin,
    get_cache_path,
)
from ctfshitcli.services.challenges import list_challenges_offline


def _sample(cid: int, *, category: str = "web", value: int = 100, solved: bool = False) -> dict:
    return {
        "id": cid,
        "name": f"Challenge {cid}",
        "category": category,
        "value": value,
        "description": "desc",
        "files": [],
        "solved_by_me": solved,
    }


@pytest.mark.unit
def test_single_open_list_challenges_offline_status_parity(tmp_path: Path) -> None:
    """list_challenges_offline preserves missing, empty_snapshot, empty_filtered, corrupt, mismatch, and ok."""
    origin_a = canonical_event_origin("https://event-a.example")
    origin_b = canonical_event_origin("https://event-b.example")

    # 1. Missing DB must not create file
    res_missing = list_challenges_offline(workspace_root=tmp_path, expected_origin=origin_a)
    assert res_missing.status == "missing"
    assert not get_cache_path(tmp_path).exists()

    # 2. Empty snapshot
    with OfflineCache(tmp_path, expected_origin=origin_a) as cache:
        cache.replace_snapshot([], solved_team_ids=set(), event_origin=origin_a)
    res_empty = list_challenges_offline(workspace_root=tmp_path, expected_origin=origin_a)
    assert res_empty.status == "empty_snapshot"

    # 3. Populated snapshot + filtered + mismatch + ok
    with OfflineCache(tmp_path, expected_origin=origin_a) as cache:
        cache.replace_snapshot(
            [_sample(1, category="web", value=100, solved=True), _sample(2, category="pwn", value=200)],
            solved_team_ids={1},
            event_origin=origin_a,
        )
    res_ok = list_challenges_offline(workspace_root=tmp_path, expected_origin=origin_a)
    assert res_ok.status == "ok"
    assert len(res_ok.challenges) == 2
    assert res_ok.solved_count == 1
    assert res_ok.earned_points == 100
    assert res_ok.total_points == 300
    assert res_ok.cache_meta is not None and res_ok.cache_meta.row_count == 2

    res_filt = list_challenges_offline(workspace_root=tmp_path, expected_origin=origin_a, category="WEB")
    assert res_filt.status == "ok"
    assert len(res_filt.challenges) == 1
    assert res_filt.cache_meta is not None and res_filt.cache_meta.row_count == 2

    res_empty_filt = list_challenges_offline(workspace_root=tmp_path, expected_origin=origin_a, category="rev")
    assert res_empty_filt.status == "empty_filtered"

    res_mismatch = list_challenges_offline(workspace_root=tmp_path, expected_origin=origin_b)
    assert res_mismatch.status == "error"
    assert "event" in (res_mismatch.error or "").lower()

    # 4. Corrupt DB
    corrupt_ws = tmp_path / "corrupt"
    corrupt_ws.mkdir()
    get_cache_path(corrupt_ws).write_bytes(b"corrupt")
    res_corrupt = list_challenges_offline(workspace_root=corrupt_ws, expected_origin=origin_a)
    assert res_corrupt.status == "error"


@pytest.mark.unit
def test_legacy_unindexed_db_read_only_no_mutation(tmp_path: Path) -> None:
    """Reading a legacy unindexed DB must not mutate schema, bytes, or create sidecars."""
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
    conn.execute("INSERT INTO challenges VALUES (1, 'LegacyWeb', 'web', 50, '', '[]', 1, 1, ?);", (now,))
    conn.commit()
    conn.close()

    size_before = db_path.stat().st_size
    res = list_challenges_offline(workspace_root=tmp_path, expected_origin="https://a.example:443", category="web")
    assert res.status == "ok"
    assert len(res.challenges) == 1
    assert db_path.stat().st_size == size_before
    for suffix in ("-wal", "-shm", "-journal"):
        assert not Path(f"{db_path}{suffix}").exists()


@pytest.mark.unit
def test_utf8_byte_limits_surrogates_and_rollback_preserved(tmp_path: Path) -> None:
    """isascii() fast path still enforces exact UTF-8 byte limits, rejects surrogates, and rolls back."""
    limits = CacheLimits(max_name_bytes=6)
    with OfflineCache(tmp_path, limits=limits) as cache:
        # 6 ASCII bytes OK
        assert cache.replace_snapshot([{"id": 1, "name": "abcdef", "category": "web", "value": 10, "solved_by_me": False}]) == 1
        # 2x 4-byte emoji = 8 UTF-8 bytes (> 6) must fail and roll back
        with pytest.raises(CacheResourceLimitError):
            cache.replace_snapshot([{"id": 2, "name": "🎉🎉", "category": "web", "value": 10, "solved_by_me": False}])
        # Lone surrogate must fail and roll back
        with pytest.raises(CacheValidationError):
            cache.replace_snapshot([{"id": 3, "name": "\ud800", "category": "web", "value": 10, "solved_by_me": False}])

    with OfflineCache(tmp_path, read_only=True) as ro:
        rows = ro.get_challenges()
        assert [r["id"] for r in rows] == [1]


@pytest.mark.unit
def test_empty_files_json_still_enforces_max_files_json_bytes(tmp_path: Path) -> None:
    """Empty files=[] ('[]', 2 bytes) must still enforce CacheLimits.max_files_json_bytes on write and read."""
    origin = canonical_event_origin("https://event.example")

    with OfflineCache(tmp_path, limits=CacheLimits(max_files_json_bytes=1)) as strict_cache:
        with pytest.raises(CacheResourceLimitError, match="files_json"):
            strict_cache.replace_snapshot([_sample(1)], event_origin=origin)

    with OfflineCache(tmp_path) as normal_cache:
        normal_cache.replace_snapshot([_sample(1)], event_origin=origin)

    with OfflineCache(tmp_path, limits=CacheLimits(max_files_json_bytes=1)) as strict_read_cache:
        with pytest.raises(CacheResourceLimitError, match="files_json"):
            strict_read_cache.get_challenges()
