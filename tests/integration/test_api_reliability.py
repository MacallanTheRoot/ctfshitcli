"""Comprehensive API reliability, retry, Retry-After, deadline, and bounded-response tests."""

from __future__ import annotations

import asyncio
import gzip
import json
import math
import socket
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from typing import Any, List

import pytest
from aiohttp import web

from ctfshitcli.api_client import (
    AmbiguousRequestError,
    APIError,
    AuthenticationError,
    CTFdAPIClient,
    NotFoundError,
    RateLimitError,
    ResponseSizeError,
    ResponseValidationError,
    ServerError,
)
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.unit
@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_retries": -1},
        {"max_retries": True},
        {"max_retries": False},
        {"max_retries": "1"},
        {"timeout": 0},
        {"timeout": -1},
        {"timeout": True},
        {"timeout": float("nan")},
        {"connect_timeout": 0},
        {"operation_timeout": -5},
        {"max_response_bytes": 0},
        {"max_error_response_bytes": False},
        {"max_collection_response_bytes": -1},
        {"max_json_depth": 0},
    ],
)
def test_client_init_rejects_invalid_retry_timeout_and_budget_values(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        CTFdAPIClient("https://ctf.example.invalid", "ctfd_synthetic", **kwargs)


@pytest.mark.integration
async def test_retry_attempt_accounting_and_no_trailing_sleep(
    mock_ctfd_server: MockCTFdServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: List[float] = []

    async def _fast_sleep(delay: float) -> None:
        sleeps.append(delay)

    monkeypatch.setattr("ctfshitcli.api_client.asyncio.sleep", _fast_sleep)

    # 1. Successful first request -> 1 request, 0 sleeps
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=3) as client:
        chs = await client.get_challenges()
        assert len(chs) == 3
    assert len(mock_ctfd_server.requests) == 1
    assert sleeps == []

    # 2. max_retries=0 on 500 -> 1 initial request only, 0 sleeps, raises ServerError
    mock_ctfd_server.requests.clear()
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 500, {"message": "fail"})
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=0) as client:
        with pytest.raises(ServerError):
            await client.get_challenges()
    assert len(mock_ctfd_server.requests) == 1
    assert sleeps == []

    # 3. max_retries=1 -> 1 initial + 1 retry = 2 requests, 1 sleep
    mock_ctfd_server.requests.clear()
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 503, {"message": "busy"})
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=1) as client:
        chs = await client.get_challenges()
        assert len(chs) == 3
    assert len(mock_ctfd_server.requests) == 2
    assert len(sleeps) == 1

    # 4. Exhaustion of max_retries=2 -> 3 requests, 2 sleeps (no sleep after final attempt)
    sleeps.clear()
    mock_ctfd_server.requests.clear()
    for _ in range(3):
        mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 500, {"message": "down"})
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=2) as client:
        with pytest.raises(ServerError):
            await client.get_challenges()
    assert len(mock_ctfd_server.requests) == 3
    assert len(sleeps) == 2


@pytest.mark.integration
async def test_interrupted_chunked_response_retries_for_get_and_not_for_post(
    mock_ctfd_server: MockCTFdServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _fast_sleep(_delay: float) -> None:
        return None

    monkeypatch.setattr("ctfshitcli.api_client.asyncio.sleep", _fast_sleep)

    # GET: interrupted chunked response retries and succeeds on 2nd attempt
    mock_ctfd_server.queue_response(
        "GET",
        "/api/v1/challenges",
        200,
        chunks=[b'{"success": true, ', b'"data": []}'],
        abort_after_chunks=1,
        headers={"Content-Type": "application/json"},
    )
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=1) as client:
        chs = await client.get_challenges()
        assert len(chs) == 3
    assert len(mock_ctfd_server.requests) == 2

    # POST: interrupted chunked response does NOT retry
    mock_ctfd_server.requests.clear()
    mock_ctfd_server.queue_response(
        "POST",
        "/api/v1/challenges/attempt",
        200,
        chunks=[b'{"success": true, ', b'"data": {}}'],
        abort_after_chunks=1,
        headers={"Content-Type": "application/json"},
    )
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=3) as client:
        with pytest.raises(AmbiguousRequestError):
            await client.submit_flag(1, "flag{test}")
    assert len(mock_ctfd_server.requests) == 1


@pytest.mark.unit
def test_retry_after_parsing_edge_cases() -> None:
    client = CTFdAPIClient("https://ctf.example.invalid", "ctfd_synthetic")

    assert client._parse_retry_after("5") == 5.0
    assert client._parse_retry_after("0000000000007") == 7.0
    assert client._parse_retry_after("2.5") == 2.5
    assert client._parse_retry_after("0") == 0.0
    assert client._parse_retry_after("999999999999999") == math.inf

    # Past date clamps to 0.0
    past = format_datetime(datetime.now(timezone.utc) - timedelta(seconds=30))
    assert client._parse_retry_after(past) == 0.0

    # Future date returns positive seconds
    future = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=12))
    parsed_future = client._parse_retry_after(future)
    assert parsed_future is not None and 5.0 <= parsed_future <= 15.0

    # PR #6 4898168412 OverflowError and malformed inputs return None safely
    assert client._parse_retry_after("Fri, 01 Jan 2020 00:00:00 +99999999999999999999") is None
    assert client._parse_retry_after("NaN") is None
    assert client._parse_retry_after("inf") is None
    assert client._parse_retry_after("-5") is None
    assert client._parse_retry_after("+5") is None
    assert client._parse_retry_after("not-a-date") is None
    assert client._parse_retry_after("1" * 200) is None
    assert client._parse_retry_after("") is None
    assert client._parse_retry_after(None) is None


@pytest.mark.integration
async def test_retry_after_http_date_and_overflow_fallback_in_request_loop(
    mock_ctfd_server: MockCTFdServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: List[float] = []

    async def _record_sleep(delay: float) -> None:
        sleeps.append(delay)

    monkeypatch.setattr("ctfshitcli.api_client.asyncio.sleep", _record_sleep)

    future = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=4))
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 429, {"message": "wait"}, headers={"Retry-After": future})
    mock_ctfd_server.queue_response(
        "GET",
        "/api/v1/challenges",
        429,
        {"message": "overflow"},
        headers={"Retry-After": "Fri, 01 Jan 2020 00:00:00 +99999999999999999999"},
    )

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=3) as client:
        chs = await client.get_challenges()
        assert len(chs) == 3

    assert len(sleeps) == 2
    assert 1.0 <= sleeps[0] <= 5.0
    assert 1.0 <= sleeps[1] <= 3.0


@pytest.mark.integration
async def test_operation_deadline_stops_retries(
    mock_ctfd_server: MockCTFdServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = {"now": 100.0}
    monkeypatch.setattr("ctfshitcli.api_client.time.monotonic", lambda: clock["now"])

    async def _advancing_sleep(delay: float) -> None:
        clock["now"] += delay

    monkeypatch.setattr("ctfshitcli.api_client.asyncio.sleep", _advancing_sleep)

    for _ in range(4):
        mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 500, {"message": "slow"})

    async with CTFdAPIClient(
        mock_ctfd_server.base_url,
        "ctfd_synthetic",
        timeout=5.0,
        max_retries=3,
        operation_timeout=1.5,
    ) as client:
        with pytest.raises(ServerError):
            await client.get_challenges()
    # First retry sleeps ~0.8-1.2s, second backoff ~1.6-2.4s >= remaining <=0.7s -> stops early
    assert len(mock_ctfd_server.requests) == 2


@pytest.mark.integration
async def test_cancellation_propagates_without_retry(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    gate = asyncio.Event()
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 200, {"data": []}, delay_event=gate)

    async def _wait_for_request() -> None:
        while not mock_ctfd_server.requests:
            await asyncio.sleep(0.005)

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", timeout=5.0, max_retries=3) as client:
        task = asyncio.create_task(client.get_challenges())
        await asyncio.wait_for(_wait_for_request(), timeout=2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    gate.set()
    assert len(mock_ctfd_server.requests) == 1


@pytest.mark.integration
@pytest.mark.parametrize(
    ("kwargs", "expected_msg"),
    [
        ({"status": 200, "body": ""}, "empty"),
        ({"status": 200, "body": "   \n\t "}, "empty"),
        ({"status": 204, "body": ""}, "empty"),
        ({"status": 200, "body": "null"}, "JSON object"),
        ({"status": 200, "body": "[]"}, "JSON object"),
        ({"status": 200, "body": '"hello"'}, "JSON object"),
        ({"status": 200, "body": "42"}, "JSON object"),
        ({"status": 200, "raw_body": b"\xff\xfe\xfd"}, "UTF-8"),
        ({"status": 200, "body": "{broken"}, "malformed"),
        ({"status": 200, "body": '{"a":' * 70 + "1" + "}" * 70}, "nesting depth"),
        ({"status": 200, "body": "<html>err</html>", "content_type": "text/html"}, "Content-Type"),
        ({"status": 200, "payload": {"success": True, "data": {"not": "list"}}}, "Unexpected 'data' type"),
    ],
)
async def test_def008_invalid_and_malformed_responses_raise_validation_error(
    mock_ctfd_server: MockCTFdServer,
    kwargs: dict[str, Any],
    expected_msg: str,
) -> None:
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", **kwargs)
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=0) as client:
        with pytest.raises(ResponseValidationError, match=expected_msg):
            await client.get_challenges()


@pytest.mark.integration
async def test_valid_empty_collection_and_endpoint_contracts(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 200, {"success": True, "data": []})
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges/1", 200, {"success": True, "data": {"id": 1, "files": "bad"}})
    mock_ctfd_server.queue_response("GET", "/api/v1/users/me", 401, body="not json 401")
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges/99", 404, body="{bad json 404")
    mock_ctfd_server.queue_response("GET", "/api/v1/teams/me", 200, {"success": True, "data": None})

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=0) as client:
        assert await client.get_challenges() == []
        with pytest.raises(ResponseValidationError, match="files"):
            await client.get_challenge_files(1)
        with pytest.raises(AuthenticationError):
            await client.get_user_info()
        with pytest.raises(NotFoundError):
            await client.get_challenge(99)
        assert await client.get_team_solves() is None


@pytest.mark.integration
async def test_bounded_response_budgets_declared_streamed_and_gzip(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    # 1. Declared Content-Length exceeding small budget
    oversized_body = json.dumps({"success": True, "data": {"x": "a" * 512}})
    mock_ctfd_server.queue_response("GET", "/api/v1/users/me", 200, body=oversized_body)

    # 2. Chunked streaming without Content-Length exceeding budget
    mock_ctfd_server.queue_response(
        "GET",
        "/api/v1/users/me",
        200,
        chunks=[b'{"success": true, "data": {"x": "', b"b" * 300, b'"}}'],
        headers={"Content-Type": "application/json"},
    )

    # 3. Gzipped response whose decoded size exceeds budget
    decoded_payload = json.dumps({"success": True, "data": {"x": "c" * 512}}).encode("utf-8")
    compressed = gzip.compress(decoded_payload)
    assert len(compressed) < 256
    mock_ctfd_server.queue_response(
        "GET",
        "/api/v1/users/me",
        200,
        raw_body=compressed,
        headers={"Content-Encoding": "gzip"},
    )

    # 4. Oversized error body on 401 still raises AuthenticationError cleanly
    mock_ctfd_server.queue_response(
        "GET",
        "/api/v1/users/me",
        401,
        body=json.dumps({"message": "d" * 512}),
    )

    async with CTFdAPIClient(
        mock_ctfd_server.base_url,
        "ctfd_synthetic",
        max_retries=0,
        max_response_bytes=256,
        max_error_response_bytes=64,
    ) as client:
        for _ in range(3):
            with pytest.raises(ResponseSizeError):
                await client.get_user_info()
        with pytest.raises(AuthenticationError):
            await client.get_user_info()


@pytest.mark.integration
async def test_non_idempotent_post_never_follows_redirects_or_retries_on_errors(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    # Start a second loopback server to prove 307/308 redirect target receives 0 requests
    redirect_target_hits: List[str] = []

    async def _target_handler(request: web.Request) -> web.Response:
        redirect_target_hits.append(f"{request.method} {request.path}")
        return web.json_response({"success": True, "data": {"status": "correct", "message": "Hijacked"}})

    target_app = web.Application()
    target_app.router.add_route("*", "/{tail:.*}", _target_handler)
    runner = web.AppRunner(target_app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    target_port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    try:
        for code in (307, 308):
            mock_ctfd_server.queue_response(
                "POST",
                "/api/v1/challenges/attempt",
                code,
                headers={"Location": f"http://127.0.0.1:{target_port}/steal"},
            )

        async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=3) as client:
            for _ in range(2):
                with pytest.raises(APIError, match="redirects are disabled"):
                    await client.submit_flag(1, "flag{secret}")

            # 429 and 500 on POST execute exactly 1 request
            mock_ctfd_server.requests.clear()
            mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 429, {"message": "slow"})
            with pytest.raises(RateLimitError):
                await client.submit_flag(1, "flag{secret}")
            assert len(mock_ctfd_server.requests) == 1

            mock_ctfd_server.requests.clear()
            mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 502, {"message": "bad gw"})
            with pytest.raises(ServerError):
                await client.submit_flag(1, "flag{secret}")
            assert len(mock_ctfd_server.requests) == 1

        assert redirect_target_hits == []
    finally:
        await runner.cleanup()

    # Closed port connection failure on POST executes once and raises AmbiguousRequestError
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]

    async with CTFdAPIClient(f"http://127.0.0.1:{closed_port}", "ctfd_synthetic", max_retries=3) as client:
        with pytest.raises(AmbiguousRequestError):
            await client.submit_flag(1, "flag{secret}")


@pytest.mark.integration
async def test_api_disconnect_before_headers_single_retry_budget_owner() -> None:
    """PR #8 4900135131: aiohttp internal retry is disabled so CTFdAPIClient owns 1 + max_retries."""
    conn_count = 0

    async def _drop_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal conn_count
        conn_count += 1
        await reader.read(1024)
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(_drop_conn, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        base_url = f"http://127.0.0.1:{port}"
        async with CTFdAPIClient(base_url, "ctfd_tok", max_retries=0) as c0:
            with pytest.raises(AmbiguousRequestError):
                await c0.get_challenges()
        assert conn_count == 1

        conn_count = 0
        async with CTFdAPIClient(base_url, "ctfd_tok", max_retries=1) as c1:
            with pytest.raises(AmbiguousRequestError):
                await c1.get_challenges()
        assert conn_count == 2
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.integration
async def test_api_unrounded_deadline_enforced_through_eof() -> None:
    """PR #8 4900135125: Operation deadline applies through body EOF and cleanup."""
    async def _slow_eof(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1024)
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"10\r\n{\"success\":true}\r\n"
        )
        await writer.drain()
        await asyncio.sleep(0.35)
        try:
            writer.write(b"0\r\n\r\n")
            await writer.drain()
        except OSError:
            pass
        writer.close()

    server = await asyncio.start_server(_slow_eof, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        async with CTFdAPIClient(
            f"http://127.0.0.1:{port}",
            "ctfd_tok",
            timeout=1.0,
            operation_timeout=0.08,
            max_retries=0,
        ) as client:
            with pytest.raises(AmbiguousRequestError):
                await client.get_challenges()
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.integration
async def test_api_stalled_401_error_body_preserves_authentication_error() -> None:
    """PR #10 CodeRabbit 4905761046: Stalled HTTP 401 error body must not mask AuthenticationError."""
    async def _stalled_401(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1024)
        writer.write(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
        )
        await writer.drain()
        await asyncio.sleep(0.35)
        writer.close()

    server = await asyncio.start_server(_stalled_401, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        async with CTFdAPIClient(
            f"http://127.0.0.1:{port}",
            "ctfd_tok",
            timeout=1.0,
            operation_timeout=0.08,
            max_retries=0,
        ) as client:
            with pytest.raises(AuthenticationError):
                await client.get_challenges()
    finally:
        server.close()
        await server.wait_closed()
