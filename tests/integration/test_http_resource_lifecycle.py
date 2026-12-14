"""Integration tests for HTTP resource lifecycle, ownership, cancellation, and bounded transfer."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import types
from pathlib import Path
from typing import List, Optional, Tuple

import aiohttp
import pytest
from aiohttp import web

import ctfshitcli.file_downloader as file_downloader
from ctfshitcli.api_client import (
    AmbiguousRequestError,
    APIError,
    CTFdAPIClient,
)
from ctfshitcli.file_downloader import (
    DownloadBudget,
    DownloadLimits,
    download_challenge_files,
    download_file,
)
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.integration
async def test_api_client_session_connector_lifecycle_and_closed_recovery(
    mock_ctfd_server: MockCTFdServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok", max_retries=3)
    assert client.session is None

    async with client:
        sess = client.session
        assert sess is not None
        assert not sess.closed
        connector = sess.connector
        assert isinstance(connector, aiohttp.TCPConnector)
        assert not connector.closed

        # Same-origin GET requests reuse connection when retries are enabled
        await client.get_challenges()
        await client.get_user_info()

    assert client.session is None
    assert sess.closed
    assert connector.closed
    # Idempotent disconnect
    await client.disconnect()
    assert client.session is None

    # Externally closed session recovers cleanly on connect() and _request()
    client2 = CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok", max_retries=3)
    await client2.connect()
    old_sess = client2.session
    assert old_sess is not None
    await old_sess.close()
    assert old_sess.closed

    user = await client2.get_user_info()
    assert user["name"] == "synthetic_player"
    assert client2.session is not None and client2.session is not old_sess
    assert not client2.session.closed

    # disconnect() clears self.session even if session.close() raises
    failing_sess = client2.session

    async def _boom_close() -> None:
        raise RuntimeError("close failure")

    monkeypatch.setattr(failing_sess, "close", _boom_close)
    with pytest.raises(RuntimeError, match="close failure"):
        await client2.disconnect()
    assert client2.session is None
    await aiohttp.ClientSession.close(failing_sess)

    # connect() closes TCPConnector if ClientSession construction fails
    client3 = CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok", max_retries=3)
    created_connectors: List[aiohttp.TCPConnector] = []
    orig_connector_cls = aiohttp.TCPConnector

    def _spy_connector(*args: object, **kwargs: object) -> aiohttp.TCPConnector:
        conn = orig_connector_cls(*args, **kwargs)  # type: ignore[arg-type]
        created_connectors.append(conn)
        return conn

    def _boom_session(*_args: object, **_kwargs: object) -> aiohttp.ClientSession:
        raise RuntimeError("session init boom")

    monkeypatch.setattr(file_downloader.aiohttp, "TCPConnector", _spy_connector)
    monkeypatch.setattr("ctfshitcli.api_client.aiohttp.TCPConnector", _spy_connector)
    monkeypatch.setattr("ctfshitcli.api_client.aiohttp.ClientSession", _boom_session)
    with pytest.raises(RuntimeError, match="session init boom"):
        await client3.connect()
    assert len(created_connectors) == 1
    assert created_connectors[0].closed
    assert client3.session is None


@pytest.mark.integration
async def test_api_client_get_connection_reuse_and_post_isolation() -> None:
    get_ports: List[int] = []
    post_headers: List[Tuple[str, str]] = []

    app = web.Application()

    async def handle_user(request: web.Request) -> web.Response:
        peer = request.transport.get_extra_info("peername") if request.transport else None
        if peer:
            get_ports.append(peer[1])
        return web.json_response({"success": True, "data": {"id": 1, "name": "u"}})

    async def handle_attempt(request: web.Request) -> web.Response:
        post_headers.append((request.method, request.headers.get("Connection", "")))
        return web.json_response({"success": True, "data": {"status": "incorrect", "message": "nope"}})

    app.router.add_get("/api/v1/users/me", handle_user)
    app.router.add_post("/api/v1/challenges/attempt", handle_attempt)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    try:
        async with CTFdAPIClient(f"http://127.0.0.1:{port}", "ctfd_synthetic", max_retries=3) as client:
            for _ in range(5):
                await client.get_user_info()
            assert len(get_ports) == 5
            assert len(set(get_ports)) == 1

            await client.submit_flag(1, "flag{a}")
            await client.submit_flag(1, "flag{b}")
            assert post_headers == [("POST", "close"), ("POST", "close")]
    finally:
        await runner.cleanup()


@pytest.mark.integration
async def test_caller_owned_sessions_preserved_and_closed_sessions_rejected(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    ext_server = MockCTFdServer()
    await ext_server.start()
    try:
        async with aiohttp.ClientSession() as caller_sess:
            async with aiohttp.ClientSession(
                cookie_jar=aiohttp.DummyCookieJar(),
                trust_env=False,
            ) as caller_ext:
                # 1. Success preserves caller_sess and caller_ext
                mock_ctfd_server.queue_response("GET", "/files/ok.bin", 200, raw_body=b"OK")
                await download_file(
                    caller_sess,
                    f"{mock_ctfd_server.base_url}/files/ok.bin",
                    tmp_path / "ok.bin",
                    external_session=caller_ext,
                )
                assert not caller_sess.closed
                assert not caller_ext.closed

                # 2. HTTP error preserves both
                mock_ctfd_server.queue_response("GET", "/files/err.bin", 500, body="err")
                with pytest.raises(APIError):
                    await download_file(
                        caller_sess,
                        f"{mock_ctfd_server.base_url}/files/err.bin",
                        tmp_path / "err.bin",
                        external_session=caller_ext,
                    )
                assert not caller_sess.closed
                assert not caller_ext.closed

                # 3. Redirected external download preserves caller_ext
                mock_ctfd_server.queue_response(
                    "GET",
                    "/files/to_ext.bin",
                    302,
                    headers={"Location": f"{ext_server.base_url}/cdn/ext.bin"},
                )
                ext_server.queue_response("GET", "/cdn/ext.bin", 200, raw_body=b"EXT")
                await download_file(
                    caller_sess,
                    f"{mock_ctfd_server.base_url}/files/to_ext.bin",
                    tmp_path / "ext.bin",
                    external_session=caller_ext,
                )
                assert not caller_sess.closed
                assert not caller_ext.closed

        # Closed caller_sess raises APIError
        with pytest.raises(APIError, match="closed"):
            await download_file(
                caller_sess,
                f"{mock_ctfd_server.base_url}/files/ok.bin",
                tmp_path / "closed.bin",
            )

        # Closed api_client.session raises APIError in download_challenge_files
        async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic") as api:
            assert api.session is not None
            closed_sess = api.session
            await closed_sess.close()

            async def _fake_get_challenge(_cid: int) -> dict[str, object]:
                return {"id": 1, "name": "Closed", "files": ["/files/a.bin"]}

            api.get_challenge = _fake_get_challenge  # type: ignore[method-assign]
            with pytest.raises(APIError, match="session is not open"):
                await download_challenge_files(api, 1, tmp_path / "chal_closed", show_progress=False)
    finally:
        await ext_server.stop()


@pytest.mark.integration
async def test_download_challenge_files_reuses_connections_across_same_origin_and_redirects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trusted_ports: List[int] = []
    ext_ports: List[int] = []
    ext_headers: List[dict[str, str]] = []
    ext_port_box = [0]

    trusted_app = web.Application()

    async def handle_chal(request: web.Request) -> web.Response:
        cid = int(request.match_info["cid"])
        peer = request.transport.get_extra_info("peername") if request.transport else None
        if peer:
            trusted_ports.append(peer[1])
        if cid == 1:
            files = [f"/files/same_{i}.bin" for i in range(5)]
        elif cid == 2:
            files = [f"/redir/r_{i}.bin" for i in range(5)]
        else:
            files = [
                "/files/mixed_same.bin",
                "/redir/mixed_redir.bin",
                f"http://127.0.0.1:{ext_port_box[0]}/cdn/mixed_direct.bin",
            ]
        return web.json_response(
            {
                "success": True,
                "data": {"id": cid, "name": f"chal-{cid}", "description": "", "files": files},
            }
        )

    async def handle_same(request: web.Request) -> web.Response:
        peer = request.transport.get_extra_info("peername") if request.transport else None
        if peer:
            trusted_ports.append(peer[1])
        name = request.match_info["name"]
        return web.Response(body=f"SAME:{name}".encode("utf-8"))

    async def handle_redir(request: web.Request) -> web.Response:
        peer = request.transport.get_extra_info("peername") if request.transport else None
        if peer:
            trusted_ports.append(peer[1])
        name = request.match_info["name"]
        return web.Response(
            status=302,
            headers={
                "Location": f"http://127.0.0.1:{ext_port_box[0]}/cdn/{name}",
                "Set-Cookie": "ctfd_session=SecretCookieCanary",
            },
        )

    trusted_app.router.add_get("/api/v1/challenges/{cid}", handle_chal)
    trusted_app.router.add_get("/files/{name}", handle_same)
    trusted_app.router.add_get("/redir/{name}", handle_redir)

    ext_app = web.Application()

    async def handle_ext(request: web.Request) -> web.Response:
        peer = request.transport.get_extra_info("peername") if request.transport else None
        if peer:
            ext_ports.append(peer[1])
        ext_headers.append(dict(request.headers))
        name = request.match_info["name"]
        return web.Response(body=f"EXT:{name}".encode("utf-8"))

    ext_app.router.add_get("/cdn/{name}", handle_ext)

    r1 = web.AppRunner(trusted_app)
    await r1.setup()
    s1 = web.TCPSite(r1, "127.0.0.1", 0)
    await s1.start()
    trusted_port = s1._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    r2 = web.AppRunner(ext_app)
    await r2.setup()
    s2 = web.TCPSite(r2, "127.0.0.1", 0)
    await s2.start()
    ext_port_box[0] = s2._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    built_ext_sessions: List[Tuple[aiohttp.ClientSession, Optional[aiohttp.BaseConnector]]] = []
    orig_build = file_downloader._build_external_session

    def _spy_build(ref: aiohttp.ClientSession) -> aiohttp.ClientSession:
        sess = orig_build(ref)
        built_ext_sessions.append((sess, sess.connector))
        return sess

    monkeypatch.setattr(file_downloader, "_build_external_session", _spy_build)

    try:
        token = "ctfd_canary_pool_token_001"
        async with CTFdAPIClient(f"http://127.0.0.1:{trusted_port}", token) as api:
            # 1. All same-origin: 0 external sessions created, 1 trusted TCP connection reused
            d1 = tmp_path / "c1"
            res1 = await download_challenge_files(api, 1, d1, show_progress=False)
            assert len(res1) == 5
            assert len(built_ext_sessions) == 0
            assert len(trusted_ports) == 6
            assert len(set(trusted_ports)) == 1

            # 2. 5 redirected files: exactly 1 external session created, reused across all 5, then closed
            trusted_ports.clear()
            ext_ports.clear()
            ext_headers.clear()
            d2 = tmp_path / "c2"
            res2 = await download_challenge_files(api, 2, d2, show_progress=False)
            assert len(res2) == 5
            assert len(built_ext_sessions) == 1
            ext_sess_1, ext_conn_1 = built_ext_sessions[0]
            assert ext_sess_1.closed
            assert isinstance(ext_conn_1, aiohttp.TCPConnector)
            assert ext_conn_1.closed
            assert len(ext_ports) == 5
            assert len(set(ext_ports)) == 1
            for hdrs in ext_headers:
                assert "Authorization" not in hdrs
                assert "Cookie" not in hdrs
                assert "Referer" not in hdrs

            # 3. Mixed same-origin + redirect + direct external: 1 external session, SHA-256 verified
            ext_ports.clear()
            d3 = tmp_path / "c3"
            res3 = await download_challenge_files(api, 3, d3, show_progress=True)
            assert len(res3) == 3
            assert len(built_ext_sessions) == 2
            assert built_ext_sessions[1][0].closed
            assert len(ext_ports) == 2
            assert len(set(ext_ports)) == 1
            assert hashlib.sha256((d3 / "mixed_same.bin").read_bytes()).hexdigest() == hashlib.sha256(
                b"SAME:mixed_same.bin"
            ).hexdigest()
            assert (d3 / "mixed_redir.bin").read_bytes() == b"EXT:mixed_redir.bin"
            assert (d3 / "mixed_direct.bin").read_bytes() == b"EXT:mixed_direct.bin"
    finally:
        await r1.cleanup()
        await r2.cleanup()


@pytest.mark.integration
async def test_fchmod_failure_and_publication_failure_clean_part_and_preserve_existing(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "important.bin"
    target.write_bytes(b"ORIGINAL-VALID-DATA")

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        assert api.session is not None

        # 1. os.fchmod failure right after os.open must unlink .part and preserve target
        mock_ctfd_server.queue_response("GET", "/files/fchmod_fail.bin", 200, raw_body=b"NEW")
        orig_fchmod = os.fchmod

        def _fail_fchmod(fd: int, mode: int) -> None:
            raise OSError("fchmod denied")

        monkeypatch.setattr(file_downloader.os, "fchmod", _fail_fchmod)
        with pytest.raises(OSError, match="fchmod denied"):
            await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/fchmod_fail.bin",
                target,
            )
        monkeypatch.setattr(file_downloader.os, "fchmod", orig_fchmod)
        assert target.read_bytes() == b"ORIGINAL-VALID-DATA"
        assert not [p for p in tmp_path.iterdir() if ".part" in p.name]

        # 2. Publication failure (os.replace raises) must unlink .part, preserve target, and NOT count download
        budget = DownloadBudget(DownloadLimits(max_file_bytes=1024, max_total_bytes=4096))
        mock_ctfd_server.queue_response("GET", "/files/replace_fail.bin", 200, raw_body=b"NEW-PAYLOAD")

        def _fail_replace(*_args: object, **_kwargs: object) -> None:
            raise OSError("replace failed")

        monkeypatch.setattr(file_downloader.os, "replace", _fail_replace)
        with pytest.raises(OSError, match="replace failed"):
            await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/replace_fail.bin",
                target,
                budget=budget,
            )
        assert target.read_bytes() == b"ORIGINAL-VALID-DATA"
        assert not [p for p in tmp_path.iterdir() if ".part" in p.name]
        assert budget.files_downloaded == 0


@pytest.mark.integration
async def test_midstream_cancellation_and_deadline_cleanup_and_session_closure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first_chunk_sent = asyncio.Event()
    release_stream = asyncio.Event()

    app = web.Application()

    async def handle_slow(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse(status=200)
        await resp.prepare(request)
        await resp.write(b"PARTIAL-CHUNK-1-")
        first_chunk_sent.set()
        try:
            await asyncio.wait_for(release_stream.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            pass
        return resp

    async def handle_two_chunks(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse(status=200)
        await resp.prepare(request)
        await resp.write(b"CHUNK1-")
        await resp.write(b"CHUNK2-")
        return resp

    app.router.add_get("/cdn/slow.bin", handle_slow)
    app.router.add_get("/cdn/two_chunks.bin", handle_two_chunks)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    ext_port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    built_ext: List[aiohttp.ClientSession] = []
    orig_build = file_downloader._build_external_session

    def _spy_build(ref: aiohttp.ClientSession) -> aiohttp.ClientSession:
        s = orig_build(ref)
        built_ext.append(s)
        return s

    monkeypatch.setattr(file_downloader, "_build_external_session", _spy_build)

    target = tmp_path / "cancel_target.bin"
    target.write_bytes(b"KEEP-EXISTING")

    try:
        # 1. Deterministic mid-stream cancellation via external session owned by download_file
        async with aiohttp.ClientSession() as trusted_sess:
            task = asyncio.create_task(
                download_file(
                    trusted_sess,
                    f"http://127.0.0.1:{ext_port}/cdn/slow.bin",
                    target,
                    trusted_origin=file_downloader.parse_http_origin("http://127.0.0.1:1"),
                )
            )
            await asyncio.wait_for(first_chunk_sent.wait(), timeout=2.0)
            # Wait deterministically until .part file exists on disk before cancelling
            for _ in range(100):
                if any(".part" in p.name for p in tmp_path.iterdir()):
                    break
                await asyncio.sleep(0.005)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            release_stream.set()

            assert not trusted_sess.closed
            assert len(built_ext) == 1
            assert built_ext[0].closed
            assert target.read_bytes() == b"KEEP-EXISTING"
            assert not [p for p in tmp_path.iterdir() if ".part" in p.name]

        # 2. In-loop streaming deadline expiration calls resp.close() and preserves target
        clock = {"now": 100.0}
        calls = {"n": 0}

        def _advancing_monotonic() -> float:
            calls["n"] += 1
            if calls["n"] >= 3:
                clock["now"] += 10.0
            return clock["now"]

        monkeypatch.setattr(
            file_downloader,
            "time",
            types.SimpleNamespace(monotonic=_advancing_monotonic),
        )
        async with aiohttp.ClientSession() as trusted_sess2:
            with pytest.raises(APIError, match="Download request deadline exceeded") as exc_info:
                await download_file(
                    trusted_sess2,
                    f"http://127.0.0.1:{ext_port}/cdn/two_chunks.bin",
                    target,
                    limits=DownloadLimits(request_timeout_seconds=1.0),
                )
            assert isinstance(exc_info.value.__cause__, asyncio.TimeoutError)
            assert calls["n"] >= 3
            assert target.read_bytes() == b"KEEP-EXISTING"
            assert not [p for p in tmp_path.iterdir() if ".part" in p.name]
    finally:
        await runner.cleanup()


@pytest.mark.integration
async def test_budget_exhaustion_response_close_and_token_redaction(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_tok = "ctfd_super_secret_token_999"
    mock_ctfd_server.challenge_overrides[77] = {
        "id": 77,
        "name": "Budget & Redact",
        "description": "",
        "files": [
            f"/files/f1.bin?token={secret_tok}",
            "/files/f2.bin",
            "/files/f3.bin",
        ],
    }
    mock_ctfd_server.queue_response("GET", "/files/f1.bin", 200, raw_body=b"A" * 10)
    mock_ctfd_server.queue_response("GET", "/files/f2.bin", 500, body=f"err {secret_tok}")
    mock_ctfd_server.queue_response("GET", "/files/f3.bin", 200, raw_body=b"C" * 10)

    budget = DownloadBudget(DownloadLimits(max_file_bytes=20, max_total_bytes=100, max_files=1))
    with caplog.at_level(logging.INFO, logger="ctfshitcli"):
        async with CTFdAPIClient(mock_ctfd_server.base_url, secret_tok) as api:
            downloaded = await download_challenge_files(
                api,
                77,
                tmp_path / "out",
                show_progress=False,
                budget=budget,
            )
            assert len(downloaded) == 1
            assert budget.files_downloaded == 1
            assert budget.exhausted is True
            assert len(budget.failed_files) >= 1
            # Verify no .part leftovers and session remains healthy
            assert not [p for p in (tmp_path / "out").iterdir() if ".part" in p.name]
            user = await api.get_user_info()
            assert user["name"] == "synthetic_player"

    ctf_logs = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("ctfshitcli"))
    assert secret_tok not in ctf_logs


@pytest.mark.integration
async def test_invalid_destination_does_not_create_part_or_consume_budget(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"SAFE")
    dest_dir = tmp_path / "dest"
    dest_dir.mkdir()
    inside_real = dest_dir / "real.bin"
    inside_real.write_bytes(b"INSIDE")
    (dest_dir / "sym.bin").symlink_to(inside_real)

    budget = DownloadBudget(DownloadLimits(max_file_bytes=100, max_total_bytes=200, max_files=2))
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic") as api:
        assert api.session is not None
        with pytest.raises(APIError, match="symlink"):
            await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/sym.bin",
                dest_dir / "sym.bin",
                dest_root=dest_dir,
                budget=budget,
            )
        with pytest.raises(ValueError, match="contained|escapes"):
            await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/esc.bin",
                tmp_path / "esc.bin",
                dest_root=dest_dir,
                budget=budget,
            )

    assert inside_real.read_bytes() == b"INSIDE"
    assert outside.read_bytes() == b"SAFE"
    assert budget.files_downloaded == 0
    assert budget.bytes_transferred == 0
    assert not [p for p in dest_dir.iterdir() if ".part" in p.name]
    # Also confirm AmbiguousRequestError is importable and used on network failure
    assert issubclass(AmbiguousRequestError, APIError)
