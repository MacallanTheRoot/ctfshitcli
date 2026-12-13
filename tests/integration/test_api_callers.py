"""Integration tests for ChallengeScraper, FlagSubmitter, HintManager, and ScoreboardTracker."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import List

import pytest

from ctfshitcli.api_client import CTFdAPIClient
from ctfshitcli.challenge_scraper import ChallengeScraper
from ctfshitcli.flag_submitter import FlagSubmitter
from ctfshitcli.hint_manager import HintManager
from ctfshitcli.scoreboard_tracker import RankingChange, ScoreboardTracker
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.integration
async def test_challenge_scraper_caching_filtering_and_stats(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic") as client:
        scraper = ChallengeScraper(client)

        first = await scraper.fetch_challenges()
        second = await scraper.fetch_challenges()
        assert len(first) == 3
        assert len(second) == 3
        assert len(mock_ctfd_server.requests) == 1  # 2nd call hit in-memory cache

        await scraper.fetch_challenges(use_cache=False)
        assert len(mock_ctfd_server.requests) == 2

        scraper.invalidate_cache()
        web_only = await scraper.get_challenges_by_category("WEB")
        assert len(web_only) == 1
        assert web_only[0]["name"] == "Easy SQLi"

        cats = await scraper.get_categories()
        assert cats == ["crypto", "pwn", "web"]

        stats = await scraper.get_statistics()
        assert stats["total_challenges"] == 3
        assert stats["solved_challenges"] == 1
        assert stats["earned_points"] == 100
        assert stats["total_points"] == 600


@pytest.mark.integration
async def test_flag_submitter_single_and_bulk_csv(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    csv_file = tmp_path / "flags.csv"
    csv_file.write_text(
        "challenge_id,flag\n"
        "1,flag{correct}\n"
        "2,flag{wrong}\n"
        "3,flag{already}\n"
        "bad_row,ignored\n"
        "2,\n",
        encoding="utf-8",
    )

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic") as client:
        submitter = FlagSubmitter(client)
        single = await submitter.submit_single_flag(1, "flag{correct}")
        assert single.correct is True
        assert single.status == "correct"

        results, summary = await submitter.submit_bulk_flags(csv_file, jitter=False)
        assert len(results) == 3
        assert summary == {
            "total": 3,
            "submitted": 3,
            "correct": 1,
            "incorrect": 1,
            "already_solved": 1,
            "paused": 0,
            "ratelimited": 0,
            "errors": 0,
            "ambiguous": 0,
            "unprocessed": 0,
            "invalid_rows": 2,
            "successful": 1,
            "failed": 1,
            "skipped": 0,
        }

        with pytest.raises(FileNotFoundError):
            await submitter.submit_bulk_flags(tmp_path / "missing.csv", jitter=False)

        empty_csv = tmp_path / "empty.csv"
        empty_csv.write_text("challenge_id,flag\n", encoding="utf-8")
        with pytest.raises(ValueError, match="No valid flags"):
            await submitter.submit_bulk_flags(empty_csv, jitter=False)


@pytest.mark.integration
async def test_hint_manager_list_and_unlock(mock_ctfd_server: MockCTFdServer) -> None:
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic") as client:
        hm = HintManager(client)
        hints = await hm.list_hints(2)
        assert len(hints) == 2

        # Hint 10 is already unlocked -> must NOT call POST /api/v1/unlocks
        req_before = len(mock_ctfd_server.requests)
        h10 = await hm.unlock_hint(10, confirmed=True)
        assert h10 is not None and h10["content"] == "Check cube root of c."
        unlock_posts = [
            r for r in mock_ctfd_server.requests[req_before:] if r.method == "POST" and r.path == "/api/v1/unlocks"
        ]
        assert unlock_posts == []

        # Hint 11 is locked -> GET, POST /api/v1/unlocks, GET
        h11 = await hm.unlock_hint(11, confirmed=True)
        assert h11 is not None and h11["content"] == "No padding was used on m."

        # Missing hint -> None
        assert await hm.unlock_hint(9999, confirmed=True) is None


@pytest.mark.integration
async def test_scoreboard_tracker_change_detection_and_polling_lifecycle(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic") as client:
        callback_fired = asyncio.Event()
        tracker = ScoreboardTracker(client, poll_interval=30, target_teams=["AlphaTeam", "DeltaForce"])
        recorded: List[RankingChange] = []

        def on_change(changes: List[RankingChange]) -> None:
            recorded.extend(changes)
            callback_fired.set()

        tracker.add_callback(on_change)

        first_board = [
            {"id": 1, "name": "AlphaTeam", "score": 200},
            {"id": 2, "name": "IgnoredTeam", "score": 100},
        ]
        changes1 = await tracker._detect_changes(first_board)
        assert len(changes1) == 1
        assert changes1[0].team_name == "AlphaTeam"
        assert changes1[0].previous_rank is None

        second_board = [
            {"id": 4, "name": "DeltaForce", "score": 500},
            {"id": 1, "name": "AlphaTeam", "score": 200},
        ]
        changes2 = await tracker._detect_changes(second_board)
        by_team = {c.team_name: c for c in changes2}
        assert by_team["DeltaForce"].current_rank == 1
        assert by_team["AlphaTeam"].previous_rank == 1
        assert by_team["AlphaTeam"].current_rank == 2

        await tracker.start_polling()
        try:
            assert await tracker.is_polling() is True
            await asyncio.wait_for(callback_fired.wait(), timeout=2.0)
            assert len(recorded) >= 1
        finally:
            await tracker.stop_polling()
        assert await tracker.is_polling() is False
