"""Unit tests for Discord notification reliability, privacy, bounded payload, and redaction."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import pytest
from aiohttp import web

from ctfshitcli.discord_notifier import send_flag_notification


@pytest.mark.unit
async def test_discord_notifier_privacy_redaction_and_bounds(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    captured: list[dict[str, Any]] = []

    async def _handler(request: web.Request) -> web.Response:
        if request.path == "/api/webhooks/111/slow":
            await asyncio.sleep(1.0)
            return web.Response(status=204)
        if request.path == "/api/webhooks/111/err":
            return web.Response(status=500, text="E" * 10_000 + " flag{secret_canary} ")
        captured.append(json.loads(await request.read()))
        return web.Response(status=204)

    app = web.Application()
    app.router.add_post("/api/webhooks/111/ok", _handler)
    app.router.add_post("/api/webhooks/111/slow", _handler)
    app.router.add_post("/api/webhooks/111/err", _handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    try:
        with monkeypatch.context() as mp:
            mp.setattr("ctfshitcli.discord_notifier.validate_discord_webhook_url", lambda u: u)

            # 1. include_flag=False omits flag from outbound embed; sanitizes backticks/spoiler/controls
            await send_flag_notification(
                webhook_url=f"http://127.0.0.1:{port}/api/webhooks/111/ok",
                challenge_name="chal`inject||test\x07",
                challenge_id=42,
                category="web",
                points=object(),  # non-serializable type coerced safely
                flag="flag{do_not_send}",
                include_flag=False,
            )
            assert len(captured) == 1
            fields = captured[0]["embeds"][0]["fields"]
            assert all(f["name"] != "Flag" for f in fields)
            assert "flag{do_not_send}" not in json.dumps(captured[0])
            assert "`" not in fields[0]["value"].strip("`").split("`")[0]

            # 2. Error response redacts submitted flag & webhook URL, bounds body read
            with caplog.at_level(logging.WARNING):
                await send_flag_notification(
                    webhook_url=f"http://127.0.0.1:{port}/api/webhooks/111/err",
                    challenge_name="chal",
                    challenge_id=1,
                    category="web",
                    points=100,
                    flag="flag{secret_canary}",
                )
            assert "flag{secret_canary}" not in caplog.text
            assert "/api/webhooks/111/err" not in caplog.text

            # 3. Finite timeout isolates slow webhook without raising
            with caplog.at_level(logging.WARNING):
                await send_flag_notification(
                    webhook_url=f"http://127.0.0.1:{port}/api/webhooks/111/slow",
                    challenge_name="chal",
                    challenge_id=1,
                    category="web",
                    points=100,
                    flag="flag{slow}",
                    timeout=0.05,
                )
            assert "timed out" in caplog.text
    finally:
        await runner.cleanup()


@pytest.mark.unit
async def test_discord_notifier_propagates_cancellation_and_rejects_oversized_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with monkeypatch.context() as mp:
        mp.setattr("ctfshitcli.discord_notifier.DISCORD_MAX_PAYLOAD_BYTES", 64)
        called = False

        def _forbid(*_a: Any, **_kw: Any) -> Any:
            nonlocal called
            called = True
            raise AssertionError("Session must not open for oversized payload")

        mp.setattr("ctfshitcli.discord_notifier.aiohttp.ClientSession", _forbid)
        await send_flag_notification(
            webhook_url="https://discord.com/api/webhooks/123456/secret",
            challenge_name="A" * 100,
            challenge_id=1,
            category="web",
            points=100,
            flag="flag{test}",
        )
        assert called is False

    # CancelledError must propagate rather than being swallowed
    async def _cancel_wait_for(coro: Any, **_kw: Any) -> Any:
        coro.close()
        raise asyncio.CancelledError()

    with monkeypatch.context() as mp:
        mp.setattr("ctfshitcli.discord_notifier.asyncio.wait_for", _cancel_wait_for)
        with pytest.raises(asyncio.CancelledError):
            await send_flag_notification(
                webhook_url="https://discord.com/api/webhooks/123456/secret",
                challenge_name="c",
                challenge_id=1,
                category="web",
                points=100,
                flag="flag{x}",
            )


@pytest.mark.unit
async def test_discord_notifier_redacts_flag_in_challenge_name_on_timeout(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def slow_handler(_request: web.Request) -> web.Response:
        await asyncio.sleep(0.3)
        return web.Response(status=204)

    app = web.Application()
    app.router.add_post("/api/webhooks/123456/tok", slow_handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    flag_val = "flag{canary_in_name_secret}"
    try:
        with caplog.at_level(logging.WARNING):
            monkeypatch.setattr("ctfshitcli.discord_notifier.DISCORD_REQUEST_TIMEOUT_SECONDS", 0.05)
            monkeypatch.setattr(
                "ctfshitcli.discord_notifier.validate_discord_webhook_url",
                lambda _u: f"http://127.0.0.1:{port}/api/webhooks/123456/tok",
            )
            await send_flag_notification(
                webhook_url=f"http://127.0.0.1:{port}/api/webhooks/123456/tok",
                challenge_name=f"Solve {flag_val}",
                challenge_id=9,
                category="misc",
                points=100,
                flag=flag_val,
                source="watch",
                timeout=0.05,
            )
        assert flag_val not in caplog.text
        assert "[REDACTED]" in caplog.text
    finally:
        await runner.cleanup()
