"""Unit tests for offline challenge search and solved-state filtering (T6.4)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin, get_cache_path
from ctfshitcli.services.challenges import (
    MAX_OFFLINE_SEARCH_BYTES,
    filter_offline_challenges,
    list_challenges_offline,
    validate_offline_search_query,
)
from ctfshitcli.workspace_manager import init_workspace


@pytest.mark.unit
def test_validate_offline_search_query_bounds_and_controls() -> None:
    """Search query validation enforces non-empty, bounded UTF-8, and no control chars."""
    assert validate_offline_search_query(None) is None
    assert validate_offline_search_query("  SQLi.*  ") == "SQLi.*"
    assert validate_offline_search_query("a" * MAX_OFFLINE_SEARCH_BYTES) == "a" * MAX_OFFLINE_SEARCH_BYTES

    with pytest.raises(ValueError, match="string"):
        validate_offline_search_query(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="empty"):
        validate_offline_search_query("   ")
    with pytest.raises(ValueError, match="control"):
        validate_offline_search_query("abc\x1b[31m")
    with pytest.raises(ValueError, match="maximum length"):
        validate_offline_search_query("a" * (MAX_OFFLINE_SEARCH_BYTES + 1))


@pytest.mark.unit
def test_filter_offline_challenges_literal_unicode_and_combined_state() -> None:
    """Literal substring (regex metacharacters treated literally), Unicode casefold, and solved/unsolved."""
    items = [
        {"id": 1, "name": "Web [a-z] .* (SQL)", "category": "web", "value": 100, "solved_by_me": True},
        {"id": 2, "name": "Şifre Çözüm", "category": "crypto", "value": 200, "solved_by_me": False},
        {"id": 3, "name": "SQLi Basics", "category": "web", "value": 150, "solved_by_me": False},
    ]

    # Regex metacharacters match literally, not as regex wildcards
    assert [c["id"] for c in filter_offline_challenges(items, search=".*")] == [1]
    assert [c["id"] for c in filter_offline_challenges(items, search="[a-z]")] == [1]
    assert [c["id"] for c in filter_offline_challenges(items, search="(sql)")] == [1]

    # Case-insensitive Unicode match
    assert [c["id"] for c in filter_offline_challenges(items, search="ŞİFRE".lower()[:0] + "şifre")] == [2]
    assert [c["id"] for c in filter_offline_challenges(items, search="ÇÖZÜM")] == [2]

    # Solved / unsolved filtering
    assert [c["id"] for c in filter_offline_challenges(items, solved_filter="solved")] == [1]
    assert [c["id"] for c in filter_offline_challenges(items, solved_filter="unsolved")] == [2, 3]
    assert [c["id"] for c in filter_offline_challenges(items, search="sql", solved_filter="unsolved")] == [3]

    with pytest.raises(ValueError, match="Invalid solved_filter"):
        filter_offline_challenges(items, solved_filter="bogus")


@pytest.mark.unit
def test_list_challenges_offline_counts_empty_states_and_errors(tmp_path: Path) -> None:
    """Offline listing separates dataset_total_count from filtered counts and classifies errors cleanly."""
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_tok")
    origin = canonical_event_origin("https://ctf.example.com")

    # Missing cache
    res_missing = list_challenges_offline(workspace_root=ws, expected_origin=origin)
    assert res_missing.status == "missing"
    assert res_missing.cache_status == "missing"

    # Empty snapshot
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot([], solved_team_ids=set(), event_origin=origin, event_name="Demo")
    res_empty = list_challenges_offline(workspace_root=ws, expected_origin=origin, search="sqli")
    assert res_empty.status == "empty_snapshot"
    assert res_empty.dataset_total_count == 0
    assert res_empty.cache_status == "empty"

    # Populated snapshot
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [
                {"id": 1, "name": "Easy SQLi", "category": "web", "value": 100, "solved_by_me": True},
                {"id": 2, "name": "Hard SQLi", "category": "web", "value": 300, "solved_by_me": False},
                {"id": 3, "name": "Baby RSA", "category": "crypto", "value": 200, "solved_by_me": False},
            ],
            solved_team_ids={1},
            event_origin=origin,
            event_name="Demo",
        )

    res_filtered = list_challenges_offline(
        workspace_root=ws,
        expected_origin=origin,
        category="web",
        search="sqli",
        solved_filter="unsolved",
    )
    assert res_filtered.status == "ok"
    assert len(res_filtered.challenges) == 1
    assert res_filtered.challenges[0]["id"] == 2
    assert res_filtered.dataset_total_count == 3
    assert res_filtered.solved_count == 0
    assert res_filtered.earned_points == 0
    assert res_filtered.total_points == 300

    res_none = list_challenges_offline(workspace_root=ws, expected_origin=origin, search="nonexistent")
    assert res_none.status == "empty_filtered"
    assert res_none.dataset_total_count == 3

    # Identity mismatch
    res_mis = list_challenges_offline(workspace_root=ws, expected_origin="https://other.example.com:443")
    assert res_mis.status == "error"
    assert res_mis.cache_status == "identity_mismatch"

    # Invalid schema (missing table)
    conn = sqlite3.connect(get_cache_path(ws))
    conn.execute("DROP TABLE challenges;")
    conn.commit()
    conn.close()
    res_schema = list_challenges_offline(workspace_root=ws, expected_origin=origin)
    assert res_schema.status == "error"
    assert res_schema.cache_status == "invalid_schema"
