"""Unit tests for src/offline_cache.py."""

from __future__ import annotations

from pathlib import Path

import pytest

from ctfshitcli.offline_cache import OfflineCache, cache_exists, get_cache_path


@pytest.mark.unit
def test_offline_cache_roundtrip_and_filtering(tmp_path: Path) -> None:
    assert not cache_exists(tmp_path)

    challenges = [
        {
            "id": 1,
            "name": "SQLi",
            "category": "Web",
            "value": 100,
            "description": "Inject SQL",
            "files": ["/files/a.zip"],
            "solved_by_me": True,
        },
        {
            "id": 2,
            "name": "RSA",
            "category": "Crypto",
            "value": 200,
            "description": "Factor N",
            "files": [],
            "solved_by_me": False,
        },
        {"name": "Missing ID should be skipped", "category": "Misc"},
    ]

    with OfflineCache(tmp_path) as cache:
        inserted = cache.upsert_challenges(challenges, solved_team_ids={2})
        assert inserted == 2
        assert cache.count() == 2
        assert cache.get_last_sync_time() is not None

        all_rows = cache.get_challenges()
        assert len(all_rows) == 2
        web_rows = cache.get_challenges(category="web")
        assert len(web_rows) == 1
        assert web_rows[0]["files"] == ["/files/a.zip"]
        assert web_rows[0]["solved_by_me"] is True

        crypto_rows = cache.get_challenges(category="CRYPTO")
        assert len(crypto_rows) == 1
        assert crypto_rows[0]["solved_by_team"] is True

    assert get_cache_path(tmp_path).is_file()
    assert cache_exists(tmp_path)

    with OfflineCache(tmp_path) as cache:
        cache.clear()
        assert cache.count() == 0

    assert not cache_exists(tmp_path)


@pytest.mark.unit
def test_offline_cache_requires_open_context(tmp_path: Path) -> None:
    cache = OfflineCache(tmp_path)
    with pytest.raises(RuntimeError, match="not open"):
        cache.get_challenges()
