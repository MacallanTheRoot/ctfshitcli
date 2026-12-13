"""Integration tests for src/api_client.py against local loopback MockCTFdServer."""

from __future__ import annotations

import asyncio
import socket
from typing import List

import pytest

from ctfshitcli.api_client import (
    AmbiguousRequestError,
    APIError,
    AuthenticationError,
    CTFdAPIClient,
    NotFoundError,
    RateLimitError,
    ResponseValidationError,
    ServerError,
)
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.integration
async def test_client_headers_url_normalization_and_session_lifecycle(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    client = CTFdAPIClient(
        base_url=f"{mock_ctfd_server.base_url}/",
        api_token="ctfd_synthetic_token_0000",
        timeout=5,
        max_retries=2,
    )
    assert client.base_url == mock_ctfd_server.base_url
    assert client.session is None

    async with client:
        assert client.session is not None
        challenges = await client.get_challenges()
        assert len(challenges) == 3

    assert client.session is None
    # disconnect() is idempotent
    await client.disconnect()
    assert client.session is None

    req = mock_ctfd_server.requests[-1]
    assert req.method == "GET"
    assert req.path == "/api/v1/challenges"
    assert req.headers.get("Authorization") == "Token ctfd_synthetic_token_0000"
    assert req.headers.get("Content-Type") == "application/json"


@pytest.mark.integration
async def test_client_auto_connects_on_request_and_cleans_up(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    client = CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", timeout=5, max_retries=1)
    try:
        user = await client.get_user_info()
        assert user["name"] == "synthetic_player"
        assert client.session is not None
    finally:
        await client.disconnect()
        assert client.session is None


@pytest.mark.integration
async def test_challenge_details_files_and_missing_files_key(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic") as client:
        c1 = await client.get_challenge(1)
        assert c1["name"] == "Easy SQLi"
        files1 = await client.get_challenge_files(1)
        assert files1 == ["/files/abc123/app.zip?token=dummy"]

        # Challenge 3 has no 'files' key in payload -> []
        files3 = await client.get_challenge_files(3)
        assert files3 == []


@pytest.mark.integration
@pytest.mark.parametrize(
    ("flag_value", "expected_status"),
    [
        ("flag{correct}", "correct"),
        ("flag{wrong}", "incorrect"),
        ("flag{already}", "already_solved"),
    ],
)
async def test_submit_flag_contract(
    mock_ctfd_server: MockCTFdServer,
    flag_value: str,
    expected_status: str,
) -> None:
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic") as client:
        resp = await client.submit_flag(2, flag_value)
    assert resp["success"] is True
    assert resp["data"]["status"] == expected_status
    req = mock_ctfd_server.requests[-1]
    assert req.method == "POST"
    assert req.path == "/api/v1/challenges/attempt"
    assert req.json_body == {"challenge_id": 2, "submission": flag_value}


@pytest.mark.integration
async def test_hints_scoreboard_user_and_team_endpoints(
    mock_ctfd_server: MockCTFdServer,
) -> None:
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic") as client:
        hints = await client.get_hints(2)
        assert len(hints) == 2
        assert mock_ctfd_server.requests[-1].query == {"challenge_id": "2"}

        locked = await client.get_hint(11)
        assert locked["content"] is None

        unlock_resp = await client.unlock_hint(11)
        assert unlock_resp["success"] is True
        assert mock_ctfd_server.requests[-1].json_body == {"target": 11, "type": "hints"}

        revealed = await client.get_hint(11)
        assert revealed["content"] == "No padding was used on m."

        sb = await client.get_scoreboard()
        assert sb[0]["name"] == "AlphaTeam"

        assert await client.check_token_validity() is True

        team = await client.get_team_solves()
        assert team is not None and team["name"] == "BetaSquad"

        mock_ctfd_server.team_mode = False
        assert await client.get_team_solves() is None


@pytest.mark.integration
async def test_non_retryable_http_errors(mock_ctfd_server: MockCTFdServer) -> None:
    mock_ctfd_server.queue_response("GET", "/api/v1/users/me", 401, {"message": "Bad token"})
    mock_ctfd_server.queue_response("GET", "/api/v1/users/me", 401, {"message": "Bad token"})
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 403, {"message": "Forbidden"})
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges/999", 404, {"message": "Missing"})

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_bad", max_retries=3) as client:
        with pytest.raises(AuthenticationError):
            await client.get_user_info()
        assert await client.check_token_validity() is False
        with pytest.raises(APIError, match="Forbidden"):
            await client.get_challenges()
        with pytest.raises(NotFoundError):
            await client.get_challenge(999)

    assert len(mock_ctfd_server.requests) == 4


@pytest.mark.integration
async def test_retryable_429_and_500_sequences(
    mock_ctfd_server: MockCTFdServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: List[float] = []
    real_sleep = asyncio.sleep

    async def fast_sleep(delay: float) -> None:
        sleeps.append(delay)
        await real_sleep(0)

    monkeypatch.setattr("ctfshitcli.api_client.asyncio.sleep", fast_sleep)

    # 429 then 200 succeeds
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 429, {"message": "Slow down"})
    # 500 then 200 succeeds
    mock_ctfd_server.queue_response("GET", "/api/v1/scoreboard", 500, {"message": "Oops"})

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=3) as client:
        chs = await client.get_challenges()
        assert len(chs) == 3
        sb = await client.get_scoreboard()
        assert len(sb) == 3

        # Exhaust 429 retries (1 initial + 3 retries = 4 attempts, 3 sleeps) -> RateLimitError
        before_429 = len(mock_ctfd_server.requests)
        for _ in range(4):
            mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 429, {"message": "Still limited"})
        with pytest.raises(RateLimitError):
            await client.get_challenges()
        assert len(mock_ctfd_server.requests) - before_429 == 4

        # Exhaust 502 retries (1 initial + 3 retries = 4 attempts, 3 sleeps) -> ServerError
        before_502 = len(mock_ctfd_server.requests)
        for _ in range(4):
            mock_ctfd_server.queue_response("GET", "/api/v1/scoreboard", 502, {"message": "Bad gateway"})
        with pytest.raises(ServerError):
            await client.get_scoreboard()
        assert len(mock_ctfd_server.requests) - before_502 == 4

    assert len(sleeps) == 8


@pytest.mark.integration
async def test_malformed_non_json_html_raises_validation_error(mock_ctfd_server: MockCTFdServer) -> None:
    mock_ctfd_server.queue_response(
        "GET", "/api/v1/challenges", 200, body="<html>not json</html>", content_type="text/html"
    )

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic", max_retries=1) as client:
        with pytest.raises(ResponseValidationError):
            await client.get_challenges()


@pytest.mark.integration
async def test_connection_refused_and_timeout_raise_api_error(
    mock_ctfd_server: MockCTFdServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Find an unbound ephemeral loopback port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]

    async with CTFdAPIClient(f"http://127.0.0.1:{closed_port}", "ctfd_synthetic", max_retries=1) as bad_client:
        with pytest.raises(APIError, match="Connection failed"):
            await bad_client.get_challenges()

    # Timeout via asyncio.Event (1 initial + 1 retry = 2 attempts)
    gate = asyncio.Event()
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 200, {"data": []}, delay_event=gate)
    mock_ctfd_server.queue_response("GET", "/api/v1/challenges", 200, {"data": []}, delay_event=gate)

    real_sleep = asyncio.sleep

    async def fast_sleep(_delay: float) -> None:
        await real_sleep(0)

    monkeypatch.setattr("ctfshitcli.api_client.asyncio.sleep", fast_sleep)

    before_timeout = len(mock_ctfd_server.requests)
    async with CTFdAPIClient(
        mock_ctfd_server.base_url,
        "ctfd_synthetic",
        timeout=0.2,
        max_retries=1,
        operation_timeout=5.0,
    ) as client:
        with pytest.raises(AmbiguousRequestError, match="Connection failed"):
            await client.get_challenges()
    assert len(mock_ctfd_server.requests) - before_timeout == 2
    gate.set()
