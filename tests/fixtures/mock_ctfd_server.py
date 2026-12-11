"""Local loopback mock CTFd HTTP server for integration tests."""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple

from aiohttp import web

from tests.fixtures.ctfd_payloads import (
    CHALLENGE_DETAILS,
    CHALLENGES_LIST,
    HINTS_BY_CHALLENGE,
    HINTS_BY_ID,
    SCOREBOARD_DATA,
    TEAM_ME,
    UNLOCKED_HINT_11,
    USER_ME,
    attempt_response,
)


@dataclass
class RecordedRequest:
    method: str
    path: str
    query: Dict[str, str]
    headers: Dict[str, str]
    json_body: Any


@dataclass
class QueuedResponse:
    status: int
    payload: Any = None
    body: Optional[str] = None
    content_type: str = "application/json"
    delay_event: Optional[asyncio.Event] = None


class MockCTFdServer:
    """In-process aiohttp server bound strictly to 127.0.0.1 on an ephemeral port."""

    def __init__(self) -> None:
        self._app = web.Application()
        self._app.router.add_route("*", "/{tail:.*}", self._handle)
        self._runner: Optional[web.AppRunner] = None
        self._site: Optional[web.TCPSite] = None
        self.port: int = 0
        self.base_url: str = ""
        self.requests: List[RecordedRequest] = []
        self._queued: Dict[Tuple[str, str], Deque[QueuedResponse]] = defaultdict(deque)
        self._pending_events: List[asyncio.Event] = []
        self.unlocked_hints: set[int] = set()
        self.team_mode: bool = True

    def queue_response(
        self,
        method: str,
        path: str,
        status: int,
        payload: Any = None,
        body: Optional[str] = None,
        content_type: str = "application/json",
        delay_event: Optional[asyncio.Event] = None,
    ) -> None:
        """Queue a one-shot response for (METHOD, path)."""
        if delay_event is not None:
            self._pending_events.append(delay_event)
        self._queued[(method.upper(), path)].append(
            QueuedResponse(
                status=status,
                payload=payload,
                body=body,
                content_type=content_type,
                delay_event=delay_event,
            )
        )

    async def start(self) -> None:
        self._runner = web.AppRunner(self._app)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, host="127.0.0.1", port=0)
        await self._site.start()
        assert self._site._server is not None
        sockets = getattr(self._site._server, "sockets", [])
        self.port = int(sockets[0].getsockname()[1])
        self.base_url = f"http://127.0.0.1:{self.port}"

    async def stop(self) -> None:
        for evt in self._pending_events:
            evt.set()
        self._pending_events.clear()
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
            self._site = None

    async def _handle(self, request: web.Request) -> web.Response:
        raw_body = await request.read()
        json_body: Any = None
        if raw_body:
            try:
                json_body = await request.json()
            except Exception:
                json_body = None

        self.requests.append(
            RecordedRequest(
                method=request.method,
                path=request.path,
                query=dict(request.query),
                headers=dict(request.headers),
                json_body=json_body,
            )
        )

        key = (request.method.upper(), request.path)
        if self._queued[key]:
            q = self._queued[key].popleft()
            if q.delay_event is not None:
                await q.delay_event.wait()
            if q.body is not None:
                return web.Response(status=q.status, text=q.body, content_type=q.content_type)
            return web.json_response(q.payload if q.payload is not None else {}, status=q.status)

        return self._default_dispatch(request.method.upper(), request.path, dict(request.query), json_body)

    def _default_dispatch(
        self,
        method: str,
        path: str,
        query: Dict[str, str],
        json_body: Any,
    ) -> web.Response:
        if method == "GET" and path == "/api/v1/challenges":
            return web.json_response({"success": True, "data": CHALLENGES_LIST})

        if method == "GET" and path.startswith("/api/v1/challenges/"):
            try:
                cid = int(path.rsplit("/", 1)[-1])
            except ValueError:
                return web.json_response({"success": False, "message": "Invalid ID"}, status=404)
            if cid not in CHALLENGE_DETAILS:
                return web.json_response({"success": False, "message": "Not found"}, status=404)
            return web.json_response({"success": True, "data": CHALLENGE_DETAILS[cid]})

        if method == "POST" and path == "/api/v1/challenges/attempt":
            submission = (json_body or {}).get("submission", "")
            if submission == "flag{correct}":
                return web.json_response(attempt_response("correct", "Correct"))
            if submission == "flag{already}":
                return web.json_response(attempt_response("already_solved", "You already solved this"))
            return web.json_response(attempt_response("incorrect", "Incorrect"))

        if method == "GET" and path == "/api/v1/scoreboard":
            return web.json_response({"success": True, "data": SCOREBOARD_DATA})

        if method == "GET" and path == "/api/v1/users/me":
            return web.json_response({"success": True, "data": USER_ME})

        if method == "GET" and path == "/api/v1/teams/me":
            if not self.team_mode:
                return web.json_response({"success": False, "message": "User mode"}, status=404)
            return web.json_response({"success": True, "data": TEAM_ME})

        if method == "GET" and path == "/api/v1/hints":
            cid = int(query.get("challenge_id", "0"))
            return web.json_response({"success": True, "data": HINTS_BY_CHALLENGE.get(cid, [])})

        if method == "GET" and path.startswith("/api/v1/hints/"):
            try:
                hid = int(path.rsplit("/", 1)[-1])
            except ValueError:
                return web.json_response({"success": False}, status=404)
            if hid == 11 and 11 in self.unlocked_hints:
                return web.json_response({"success": True, "data": UNLOCKED_HINT_11})
            if hid in HINTS_BY_ID:
                return web.json_response({"success": True, "data": HINTS_BY_ID[hid]})
            return web.json_response({"success": False, "message": "Hint not found"}, status=404)

        if method == "POST" and path == "/api/v1/unlocks":
            target = (json_body or {}).get("target")
            if isinstance(target, int):
                self.unlocked_hints.add(target)
            return web.json_response({"success": True, "data": {"target": target, "type": "hints"}})

        return web.json_response({"success": False, "message": "Not found"}, status=404)
