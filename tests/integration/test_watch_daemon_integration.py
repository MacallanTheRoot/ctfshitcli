"""Integration tests for start_watch_daemon against MockCTFdServer."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from ctfshitcli.api_client import CTFdAPIClient
from ctfshitcli.config_manager import ConfigManager, CTFdConfig
from ctfshitcli.submission_history import load_attempts_result
from ctfshitcli.watch_daemon import WatcherLimits, start_watch_daemon
from ctfshitcli.workspace_manager import add_challenge, init_workspace
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.integration
async def test_start_watch_daemon_end_to_end_with_mock_ctfd(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, mock_ctfd_server.base_url, "ctfd_synthetic", "WatchTest")
    chal_dir = add_challenge("web/sqli", challenge_id=1, points=100, workspace_root=ws)["root"]

    cfg = ConfigManager(
        CTFdConfig(
            ctf_url=mock_ctfd_server.base_url,
            ctf_token="ctfd_synthetic",
            ctf_name="WatchTest",
            max_retries=0,
        )
    )
    stop_event = asyncio.Event()

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=0) as client:
        daemon_task = asyncio.create_task(
            start_watch_daemon(
                ws,
                client,
                cfg,
                workspace_root=ws,
                limits=WatcherLimits(debounce_seconds=0.02, shutdown_timeout_seconds=1.0),
                stop_event=stop_event,
            )
        )
        await asyncio.sleep(0.15)
        (chal_dir / "flag.txt").write_text("flag{correct}", encoding="utf-8")

        # Wait deterministically for local metadata update
        for _ in range(40):
            meta = json.loads((chal_dir / ".challenge.json").read_text(encoding="utf-8"))
            if meta.get("solved") is True:
                break
            await asyncio.sleep(0.05)

        stop_event.set()
        await asyncio.wait_for(daemon_task, timeout=3.0)

    meta = json.loads((chal_dir / ".challenge.json").read_text(encoding="utf-8"))
    assert meta["solved"] is True
    assert meta["flag"] == "flag{correct}"

    hist = load_attempts_result(chal_dir)
    assert hist.status == "ok"
    assert hist.attempts[-1]["result"] == "correct"
    assert hist.attempts[-1]["source"] == "watch"

    post_reqs = [r for r in mock_ctfd_server.requests if r.method == "POST"]
    assert len(post_reqs) == 1
