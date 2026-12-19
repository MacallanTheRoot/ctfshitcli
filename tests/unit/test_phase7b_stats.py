"""Unit tests for T7.5 local workspace and team statistics."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from ctfshitcli.adapters import LocalWorkspaceAdapter
from ctfshitcli.i18n import validate_catalogue_completeness
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.output_json import serialize_stats_report
from ctfshitcli.services.stats import (
    aggregate_challenge_records,
    collect_workspace_stats,
    compute_percentage,
)
from ctfshitcli.workspace_manager import WORKSPACE_CONFIG_FILENAME


def _write_challenge_dir(
    workspace: Path,
    category: str,
    slug: str,
    *,
    cid: int,
    name: str,
    solved: bool = False,
    flag: str = "",
) -> Path:
    cdir = workspace / category / slug
    cdir.mkdir(parents=True, exist_ok=True)
    meta = {
        "id": cid,
        "name": name,
        "category": category,
        "solved": solved,
    }
    if flag:
        meta["flag"] = flag
    (cdir / ".challenge.json").write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    return cdir


def test_compute_percentage_deterministic() -> None:
    assert compute_percentage(None, 10) is None
    assert compute_percentage(1, None) is None
    assert compute_percentage(0, 0) == 0.0
    assert compute_percentage(1, 3) == 33.33
    assert compute_percentage(2, 3) == 66.67
    assert compute_percentage(3, 3) == 100.0


def test_empty_workspace_returns_unavailable_without_inventing_data(tmp_path: Path) -> None:
    report = collect_workspace_stats(cwd=tmp_path)
    assert report.data_source == "unavailable"
    assert report.total_challenges is None
    assert report.completed_challenges is None
    assert report.individual_attribution_available is False
    assert report.categories == ()
    assert report.activity.available is False
    assert validate_catalogue_completeness() == ()


def test_stats_exclude_challenges_and_activity_from_nested_workspaces(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    child = parent / "unrelated"
    child.mkdir(parents=True)
    (parent / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_url":"https://parent.example.invalid"}', encoding="utf-8")
    (child / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_url":"https://child.example.invalid"}', encoding="utf-8")
    _write_challenge_dir(parent, "Web", "parent", cid=1, name="Parent challenge")
    child_challenge = _write_challenge_dir(child, "Crypto", "child", cid=1, name="Child challenge", solved=True)
    (child_challenge / "attempts.json").write_text('[{"result":"correct"}]', encoding="utf-8")

    parent_report = collect_workspace_stats(cwd=parent)
    child_report = collect_workspace_stats(cwd=child)

    assert (parent_report.total_challenges, parent_report.completed_challenges) == (1, 0)
    assert [row.category for row in parent_report.categories] == ["Web"]
    assert not parent_report.activity.available
    assert (child_report.total_challenges, child_report.completed_challenges) == (1, 1)
    assert child_report.activity.total_attempts == 1


def test_stats_with_cache_local_unicode_duplicates_and_activity(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text(
        json.dumps({"event_name": "Kış CTF", "ctf_url": "https://ctf.example.org"}),
        encoding="utf-8",
    )

    c1 = _write_challenge_dir(ws, "Kripto", "rsa-1", cid=1, name="RSA Giriş", solved=True, flag="CTF{secret_1}")
    _write_challenge_dir(ws, "Web", "sqli-1", cid=2, name="SQLi", solved=False)

    (c1 / "attempts.json").write_text(
        json.dumps(
            [
                {"timestamp": "2026-12-16T10:00:00+00:00", "outcome": "incorrect", "flag": "CTF{wrong}"},
                {"timestamp": "2026-12-16T10:05:00+00:00", "outcome": "correct", "flag": "CTF{secret_1}"},
                {"timestamp": "", "outcome": "incorrect", "flag": "CTF{empty_ts}"},
            ]
        ),
        encoding="utf-8",
    )

    with OfflineCache(ws) as cache:
        cache.replace_snapshot(
            [
                {"id": 1, "name": "RSA Giriş", "category": "Kripto", "value": 100, "solved_by_me": True},
                {"id": 2, "name": "SQLi", "category": "Web", "value": 200, "solved_by_me": False},
                {"id": 3, "name": "NoCat", "category": "", "value": None, "solved_by_me": False},
            ],
            solved_team_ids={1, 3},
            event_origin=canonical_event_origin("https://ctf.example.org"),
            event_name="Kış CTF",
        )

    adapter = LocalWorkspaceAdapter()
    report = adapter.get_stats(cwd=ws)

    assert report.data_source == "cache_and_local"
    assert report.event_name == "Kış CTF"
    assert report.total_challenges == 3
    assert report.completed_challenges == 2
    assert report.remaining_challenges == 1
    assert report.completion_pct == 66.67
    assert report.earned_points == 100
    assert report.total_points == 300
    assert report.points_pct == 33.33
    assert report.points_incomplete is False
    assert report.missing_category_count == 1
    assert report.partial_records_count == 0
    assert report.local_challenges_total == 2
    assert report.workspace_coverage_pct == 66.67
    assert report.individual_attribution_available is False

    assert report.activity.available is True
    assert report.activity.total_attempts == 3
    assert report.activity.accepted_attempts == 1
    assert report.activity.missing_timestamp_count == 1
    assert report.activity.earliest_activity_at == "2026-12-16T10:00:00+00:00"
    assert report.activity.last_activity_at == "2026-12-16T10:05:00+00:00"

    cat_names = [row.category for row in report.categories]
    assert cat_names == ["Kripto", "Uncategorized", "Web"]

    payload = serialize_stats_report(report)
    assert payload["schema_version"] == "1.0"
    assert payload["command"] == "stats"
    dumped = json.dumps(payload, ensure_ascii=False)
    assert "CTF{secret_1}" not in dumped
    assert "CTF{wrong}" not in dumped


def test_stats_local_only_and_readonly_0o555_safe(tmp_path: Path) -> None:
    ws = tmp_path / "ro-ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text(json.dumps({"event_name": "RO CTF"}), encoding="utf-8")
    _write_challenge_dir(ws, "Misc", "hello", cid=10, name="Hello", solved=True)
    os.chmod(ws, 0o555)
    try:
        report = collect_workspace_stats(cwd=ws)
        assert report.data_source == "local"
        assert report.total_challenges == 1
        assert report.completed_challenges == 1
        assert report.earned_points is None
        assert report.total_points is None
        assert sorted(p.name for p in ws.iterdir()) == [WORKSPACE_CONFIG_FILENAME, "Misc"]
    finally:
        os.chmod(ws, 0o755)


def test_aggregate_challenge_records_duplicates_and_incomplete_fields() -> None:
    cat_map, dupes, missing_cat, partial, pts_inc = aggregate_challenge_records(
        [
            {"id": 1, "category": "Web", "value": 100, "solved_by_me": False, "solved_by_team": True},
            {"id": 1, "category": "Web", "value": 100, "solved_by_me": False, "solved_by_team": True},
            {"id": 2, "category": "", "value": None, "solved_by_me": True, "solved_by_team": False},
        ]
    )
    assert dupes == 1
    assert missing_cat == 1
    assert partial == 1
    assert pts_inc is True
    assert cat_map["Web"] == {"total": 2, "solved": 2, "earned": 200, "points": 200}
    assert cat_map["Uncategorized"] == {"total": 1, "solved": 1, "earned": 0, "points": 0}


def test_stats_missing_profile_returns_error() -> None:
    report = collect_workspace_stats(profile="nonexistent-profile-xyz")
    assert report.data_source == "unavailable"
    assert any("nonexistent-profile-xyz" in err or "Profile" in err for err in report.errors)


def test_stats_local_only_category_in_cache_mode_preserves_summary_sum(tmp_path: Path) -> None:
    ws = tmp_path / "ws_mixed"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text(
        json.dumps({"event_name": "Mixed CTF", "ctf_url": "https://ctf.example.org"}),
        encoding="utf-8",
    )
    _write_challenge_dir(ws, "LocalOnly", "untracked", cid=99, name="Untracked", solved=True)
    with OfflineCache(ws) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "Web1", "category": "Web", "value": 100, "solved_by_me": True}],
            solved_team_ids={1},
            event_origin=canonical_event_origin("https://ctf.example.org"),
            event_name="Mixed CTF",
        )

    report = collect_workspace_stats(cwd=ws)
    assert report.total_challenges == 1
    assert report.completed_challenges == 1
    by_cat = {r.category: r for r in report.categories}
    assert by_cat["LocalOnly"].source == "local"
    assert by_cat["LocalOnly"].total is None
    assert by_cat["LocalOnly"].completed is None
    assert by_cat["LocalOnly"].local_dirs_total == 1
    assert by_cat["LocalOnly"].local_dirs_solved == 1
    assert sum(r.total for r in report.categories if r.total is not None) == report.total_challenges
    assert sum(r.completed for r in report.categories if r.completed is not None) == report.completed_challenges


def test_stats_empty_initialized_workspace_and_corrupt_attempts_warning(tmp_path: Path) -> None:
    ws = tmp_path / "ws_empty_init"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text(json.dumps({"event_name": "Empty Init"}), encoding="utf-8")
    cdir = ws / "Misc" / "bad_hist"
    cdir.mkdir(parents=True)
    (cdir / "attempts.json").write_text("{corrupt json", encoding="utf-8")

    report = collect_workspace_stats(cwd=ws)
    assert report.data_source == "unavailable"
    assert report.total_challenges is None
    assert report.warnings

    # Empty initialized workspace with zero challenges at all
    ws2 = tmp_path / "ws_zero"
    ws2.mkdir()
    (ws2 / WORKSPACE_CONFIG_FILENAME).write_text(json.dumps({"event_name": "Zero"}), encoding="utf-8")
    rep2 = collect_workspace_stats(cwd=ws2)
    assert rep2.data_source == "unavailable"
    assert any("Neither an offline cache" in lim for lim in rep2.limitations)


def test_stats_canonical_submitted_at_result_and_mixed_tz_ordering(tmp_path: Path) -> None:
    ws = tmp_path / "ws_canon"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text(json.dumps({"event_name": "Canon CTF"}), encoding="utf-8")
    cdir = _write_challenge_dir(ws, "Web", "auth", cid=5, name="Auth", solved=True)
    # Canonical log_attempt keys: result + submitted_at, with mixed timezone offsets.
    # 2026-12-16T11:30:00+03:00 == 08:30:00 UTC (earliest!)
    # 2026-12-16T10:00:00+00:00 == 10:00:00 UTC
    # 2026-12-16T13:30:00+03:00 == 10:30:00 UTC (latest!)
    (cdir / "attempts.json").write_text(
        json.dumps(
            [
                {"submitted_at": "2026-12-16T10:00:00+00:00", "result": "incorrect", "flag": "CTF{x}"},
                {"submitted_at": "2026-12-16T11:30:00+03:00", "result": "incorrect", "flag": "CTF{y}"},
                {"submitted_at": "2026-12-16T13:30:00+03:00", "result": "correct", "flag": "CTF{z}"},
                {"timestamp": "2026-12-16T09:00:00+00:00", "outcome": "correct", "flag": "CTF{legacy}"},
                {"time": "malformed", "status": "correct"},
                {"timestamp": "0001-01-01T00:00:00+03:00", "correct": True},
            ]
        ),
        encoding="utf-8",
    )

    report = collect_workspace_stats(cwd=ws)
    assert report.activity.available is True
    assert report.activity.total_attempts == 6
    assert report.activity.accepted_attempts == 4
    assert report.activity.missing_timestamp_count == 2
    assert report.activity.earliest_activity_at == "2026-12-16T11:30:00+03:00"
    assert report.activity.last_activity_at == "2026-12-16T13:30:00+03:00"



@pytest.mark.parametrize("initial_cache", ["empty", "missing", "corrupt"])
def test_stats_uses_cache_status_and_totals_from_the_same_snapshot(tmp_path: Path, initial_cache: str) -> None:
    from ctfshitcli.offline_cache import get_cache_path
    from ctfshitcli.services.challenges import list_challenges_offline
    from ctfshitcli.services.status import collect_workspace_status

    origin = "https://ctf.example.org"
    (tmp_path / WORKSPACE_CONFIG_FILENAME).write_text(json.dumps({"ctf_url": origin}), encoding="utf-8")
    _write_challenge_dir(tmp_path, "Web", "first", cid=1, name="First")
    if initial_cache == "empty":
        with OfflineCache(tmp_path):
            pass
    elif initial_cache == "corrupt":
        get_cache_path(tmp_path).write_bytes(b"Fixture: invalid SQLite")
    old_status = collect_workspace_status(cwd=tmp_path)
    assert old_status.cache_status == initial_cache
    if initial_cache == "corrupt":
        get_cache_path(tmp_path).unlink()
    with OfflineCache(tmp_path) as cache:
        cache.replace_snapshot(
            [
                {"id": 1, "name": "First", "category": "Web", "value": 100},
                {"id": 2, "name": "Second", "category": "Web", "value": 100},
            ],
            event_origin=canonical_event_origin(origin),
            solved_team_ids=set(),
        )

    offline = list_challenges_offline(workspace_root=tmp_path, expected_origin=canonical_event_origin(origin))
    report = collect_workspace_stats(cwd=tmp_path, preloaded_status=old_status, preloaded_offline=offline)
    assert report.cache_status == "ok"
    assert report.total_challenges == 2
    assert report.workspace_coverage_pct == 50.0
    assert not report.errors and report.cache_available
    assert not any("contains 0 challenges" in warning or "is not present" in warning for warning in report.warnings)
