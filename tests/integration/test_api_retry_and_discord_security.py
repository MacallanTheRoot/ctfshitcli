"""Integration tests for SEC-07 (Discord webhook safety) and SEC-09 (API retry safety)."""

from __future__ import annotations

import json
import logging
import socket
from typing import Any, List

import aiohttp
import pytest
from aiohttp import web

from ctfshitcli.api_client import APIError, CTFdAPIClient, RateLimitError, ServerError
from ctfshitcli.config_manager import CTFdConfig
from ctfshitcli.discord_notifier import send_flag_notification
from tests.fixtures.mock_ctfd_server import MockCTFdServer

# ── SEC-07: Discord webhook validation, redirect rejection, allowed_mentions ──


@pytest.mark.integration
@pytest.mark.parametrize(
    "bad_webhook",
    [
        "http://discord.com/api/webhooks/123/secret",
        "https://evil.example/api/webhooks/123/secret",
        "https://127.0.0.1/api/webhooks/123/secret",
        "https://169.254.169.254/api/webhooks/123/secret",
        "https://user:pass@discord.com/api/webhooks/123/secret",
        "https://discord.com:8443/api/webhooks/123/secret",
        "https://discord.com/api/webhooks/123/secret#frag",
        "https://discord.com/api/webhooks/notanid/secret",
        "https://discord.com/other/path",
    ],
)
def test_sec07_config_rejects_unsafe_discord_webhooks(bad_webhook: str) -> None:
    with pytest.raises(ValueError, match="discord_webhook_url"):
        CTFdConfig(
            ctf_url="https://ctf.example.invalid",
            ctf_token="ctfd_synthetic",
            discord_webhook_url=bad_webhook,
        )


@pytest.mark.integration
@pytest.mark.parametrize(
    "good_webhook",
    [
        "https://discord.com/api/webhooks/123456789012345678/AbCdEf_0123-xy",
        "https://discordapp.com/api/v10/webhooks/123456789012345678/AbCdEf_0123-xy",
        "https://canary.discord.com/api/webhooks/123456789012345678/AbCdEf_0123-xy",
        "https://ptb.discord.com/api/webhooks/123456789012345678/AbCdEf_0123-xy",
    ],
)
def test_sec07_config_accepts_official_https_discord_webhooks(good_webhook: str) -> None:
    cfg = CTFdConfig(
        ctf_url="https://ctf.example.invalid",
        ctf_token="ctfd_synthetic",
        discord_webhook_url=good_webhook,
    )
    assert cfg.discord_webhook_url == good_webhook


@pytest.mark.integration
async def test_sec07_notifier_rejects_invalid_url_before_session(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    opened = 0

    def _forbid_session(*_args: Any, **_kwargs: Any) -> object:
        nonlocal opened
        opened += 1
        raise AssertionError("ClientSession must not be created for invalid webhook URL")

    with monkeypatch.context() as mp:
        mp.setattr("ctfshitcli.discord_notifier.aiohttp.ClientSession", _forbid_session)
        with caplog.at_level(logging.WARNING):
            await send_flag_notification(
                webhook_url="http://169.254.169.254/latest/meta-data",
                challenge_name="chal",
                challenge_id=1,
                category="web",
                points=100,
                flag="flag{test}",
            )
    assert opened == 0


@pytest.mark.integration
async def test_sec07_notifier_sends_allowed_mentions_and_rejects_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    async def _handle_webhook(request: web.Request) -> web.Response:
        if request.path == "/redirect":
            return web.Response(status=302, headers={"Location": "https://evil.example/steal"})
        captured["body"] = json.loads(await request.read())
        return web.Response(status=204)

    app = web.Application()
    app.router.add_post("/api/webhooks/123456/tok_abc", _handle_webhook)
    app.router.add_post("/redirect", _handle_webhook)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    try:
        with monkeypatch.context() as mp:
            # Allow test to route validated Discord URL to local loopback server
            mp.setattr(
                "ctfshitcli.discord_notifier.validate_discord_webhook_url",
                lambda u: u,
            )
            post_kwargs: list[dict[str, Any]] = []
            real_session_cls = aiohttp.ClientSession

            def _wrapped_session(*args: Any, **kwargs: Any) -> Any:
                sess = real_session_cls(*args, **kwargs)
                orig_post = sess.post

                def _recording_post(url: str, **p_kwargs: Any) -> Any:
                    post_kwargs.append(dict(p_kwargs))
                    return orig_post(url, **p_kwargs)

                sess.post = _recording_post  # type: ignore[method-assign]
                return sess

            mp.setattr("ctfshitcli.discord_notifier.aiohttp.ClientSession", _wrapped_session)

            await send_flag_notification(
                webhook_url=f"http://127.0.0.1:{port}/api/webhooks/123456/tok_abc",
                challenge_name="@everyone",
                challenge_id=1,
                category="web",
                points=100,
                flag="flag{x}",
            )
            assert captured["body"]["allowed_mentions"] == {"parse": []}
            assert post_kwargs[-1]["allow_redirects"] is False

            # Redirect must not be followed
            await send_flag_notification(
                webhook_url=f"http://127.0.0.1:{port}/redirect",
                challenge_name="chal",
                challenge_id=1,
                category="web",
                points=100,
                flag="flag{x}",
            )
            assert post_kwargs[-1]["allow_redirects"] is False
    finally:
        await runner.cleanup()


# ── SEC-09: Non-idempotent POST no-retry & Retry-After handling ───────────────


@pytest.mark.integration
async def test_sec09_post_requests_do_not_retry_on_5xx_429_or_connection_error(
    mock_ctfd_server: MockCTFdServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: List[float] = []

    async def _fast_sleep(delay: float) -> None:
        sleeps.append(delay)

    with monkeypatch.context() as mp:
        mp.setattr("ctfshitcli.api_client.asyncio.sleep", _fast_sleep)

        mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 500, {"message": "Err"})
        mock_ctfd_server.queue_response("POST", "/api/v1/unlocks", 429, {"message": "Slow"}, headers={"Retry-After": "5"})

        async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=3) as client:
            with pytest.raises(ServerError):
                await client.submit_flag(1, "flag{a}")
            assert len([r for r in mock_ctfd_server.requests if r.path == "/api/v1/challenges/attempt"]) == 1

            with pytest.raises(RateLimitError):
                await client.unlock_hint(11)
            assert len([r for r in mock_ctfd_server.requests if r.path == "/api/v1/unlocks"]) == 1

        assert sleeps == []

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]

        async with CTFdAPIClient(f"http://127.0.0.1:{closed_port}", "ctfd_synthetic", max_retries=3) as bad_client:
            with pytest.raises(APIError, match="Connection failed"):
                await bad_client.submit_flag(1, "flag{b}")
        assert sleeps == []


@pytest.mark.integration
async def test_sec09_get_429_honors_and_rejects_excessive_retry_after(
    mock_ctfd_server: MockCTFdServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: List[float] = []

    async def _record_sleep(delay: float) -> None:
        sleeps.append(delay)

    with monkeypatch.context() as mp:
        mp.setattr("ctfshitcli.api_client.asyncio.sleep", _record_sleep)

        mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 429, {"message": "Wait"}, headers={"Retry-After": "7"})
        mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 429, {"message": "WaitLong"}, headers={"Retry-After": "9999"})

        async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=3) as client:
            with pytest.raises(RateLimitError):
                await client.get_challenges()

    assert sleeps == [7.0]
    assert len(mock_ctfd_server.requests) == 2
