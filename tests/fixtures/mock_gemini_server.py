"""Local loopback mock Gemini HTTP server for AI assistant integration tests."""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple

from aiohttp import web


@dataclass
class RecordedGeminiRequest:
    method: str
    path: str
    query: Dict[str, str]
    raw_query: str
    headers: Dict[str, str]
    raw_body: bytes
    json_body: Any


@dataclass
class QueuedGeminiResponse:
    status: int
    payload: Any = None
    body: Optional[str] = None
    raw_body: Optional[bytes] = None
    content_type: str = "application/json"
    headers: Optional[Dict[str, str]] = None
    chunks: Optional[List[bytes]] = None
    abort_after_chunks: Optional[int] = None
    delay_event: Optional[asyncio.Event] = None


class MockGeminiServer:
    """In-process aiohttp server bound strictly to 127.0.0.1 on an ephemeral port."""

    def __init__(self, expected_api_key: Optional[str] = None) -> None:
        self._app = web.Application()
        self._app.router.add_route("*", "/{tail:.*}", self._handle)
        self._runner: Optional[web.AppRunner] = None
        self._site: Optional[web.TCPSite] = None
        self.port: int = 0
        self.base_url: str = ""
        self.expected_api_key: Optional[str] = expected_api_key
        self.requests: List[RecordedGeminiRequest] = []
        self._queued: Dict[Tuple[str, str], Deque[QueuedGeminiResponse]] = defaultdict(deque)
        self._pending_events: List[asyncio.Event] = []
        self.default_models: List[Dict[str, Any]] = [
            {
                "name": "models/gemini-2.5-flash",
                "supportedGenerationMethods": ["generateContent"],
            },
            {
                "name": "models/gemini-2.5-pro",
                "supportedGenerationMethods": ["generateContent"],
            },
        ]
        self.default_reply_text: str = "## Analysis\n\nSynthetic vulnerability report."

    def queue_response(
        self,
        method: str,
        path: str,
        status: int,
        payload: Any = None,
        body: Optional[str] = None,
        raw_body: Optional[bytes] = None,
        content_type: str = "application/json",
        headers: Optional[Dict[str, str]] = None,
        chunks: Optional[List[bytes]] = None,
        abort_after_chunks: Optional[int] = None,
        delay_event: Optional[asyncio.Event] = None,
    ) -> None:
        """Queue a one-shot response for (METHOD, path)."""
        if delay_event is not None:
            self._pending_events.append(delay_event)
        self._queued[(method.upper(), path)].append(
            QueuedGeminiResponse(
                status=status,
                payload=payload,
                body=body,
                raw_body=raw_body,
                content_type=content_type,
                headers=headers,
                chunks=chunks,
                abort_after_chunks=abort_after_chunks,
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

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        raw_body = await request.read()
        json_body: Any = None
        if raw_body:
            try:
                json_body = await request.json()
            except Exception:
                json_body = None

        self.requests.append(
            RecordedGeminiRequest(
                method=request.method,
                path=request.path,
                query=dict(request.query),
                raw_query=request.query_string,
                headers=dict(request.headers),
                raw_body=raw_body,
                json_body=json_body,
            )
        )

        key = (request.method.upper(), request.path)
        if self._queued[key]:
            q = self._queued[key].popleft()
            if q.delay_event is not None:
                await q.delay_event.wait()
            if q.chunks is not None:
                resp = web.StreamResponse(status=q.status, headers=q.headers)
                await resp.prepare(request)
                for idx, chunk in enumerate(q.chunks):
                    if q.abort_after_chunks is not None and idx >= q.abort_after_chunks:
                        if request.transport is not None:
                            request.transport.abort()
                        return resp
                    await resp.write(chunk)
                await resp.write_eof()
                return resp

            if q.raw_body is not None:
                return web.Response(
                    status=q.status,
                    body=q.raw_body,
                    content_type=q.content_type,
                    headers=q.headers,
                )
            if q.body is not None:
                return web.Response(
                    status=q.status,
                    text=q.body,
                    content_type=q.content_type,
                    headers=q.headers,
                )
            return web.json_response(
                q.payload if q.payload is not None else {},
                status=q.status,
                headers=q.headers,
            )

        if self.expected_api_key is not None:
            provided = request.headers.get("x-goog-api-key")
            if provided != self.expected_api_key:
                return web.json_response(
                    {"error": {"code": 401, "message": "API key not valid."}},
                    status=401,
                )

        if request.method.upper() == "GET" and request.path == "/v1beta/models":
            return web.json_response({"models": self.default_models})

        if (
            request.method.upper() == "POST"
            and request.path.startswith("/v1beta/models/")
            and request.path.endswith(":generateContent")
        ):
            return web.json_response(
                {
                    "candidates": [
                        {
                            "content": {
                                "parts": [{"text": self.default_reply_text}],
                            },
                            "finishReason": "STOP",
                        }
                    ]
                }
            )

        return web.json_response({"error": {"code": 404, "message": "Not found"}}, status=404)
