"""Regression tests for trusted-origin authentication, redirect policy, and credential privacy (T2.3 / SEC-04)."""

from __future__ import annotations

import logging
from pathlib import Path

import aiohttp
import pytest
from rich.console import Console

import ctfshitcli.file_downloader as file_downloader
from ctfshitcli.api_client import APIError, CTFdAPIClient
from ctfshitcli.file_downloader import (
    _resolve_file_url,
    download_challenge_files,
    download_file,
)
from ctfshitcli.security import is_sensitive_local_host, parse_http_origin
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.unit
def test_parse_http_origin_normalization_and_validation() -> None:
    o1 = parse_http_origin("HTTP://CTF.EXAMPLE.COM:80/api")
    o2 = parse_http_origin("http://ctf.example.com/files/a.zip")
    assert o1 == o2
    assert o1.scheme == "http"
    assert o1.host == "ctf.example.com"
    assert o1.port == 80

    assert parse_http_origin("https://ctf.example.com:443/x") == parse_http_origin("https://ctf.example.com/y")
    assert parse_http_origin("https://ctf.example.com:8443/x") != parse_http_origin("https://ctf.example.com/x")
    assert parse_http_origin("http://ctf.example.com/x") != parse_http_origin("https://ctf.example.com/x")

    # IPv6 canonicalization
    assert parse_http_origin("http://[0:0:0:0:0:0:0:1]:8080/a") == parse_http_origin("http://[::1]:8080/b")

    # IDNA punycode normalization
    assert parse_http_origin("https://Bücher.example/a") == parse_http_origin("https://xn--bcher-kva.example/b")

    # Embedded userinfo rejected by default, allowed only for explicit base_url
    with pytest.raises(ValueError):
        parse_http_origin("https://user:pass@ctf.example.invalid/a")
    base_o = parse_http_origin("https://user:pass@ctf.example.invalid/a", allow_userinfo=True)
    assert base_o.host == "ctf.example.invalid"

    # Unsafe schemes and malformed hosts rejected
    for bad in [
        "file:///etc/passwd",
        "ftp://ctf.example.invalid/a",
        "javascript:alert(1)",
        "//ctf.example.invalid/a",
        "https://127.0.0.1\\@evil.invalid/a",
        "https://0177.0.0.1/a",
        "https://2130706433/a",
        "https://[::1%25eth0]/a",
        "https://ctf.example.invalid\x00/a",
    ]:
        with pytest.raises(ValueError):
            parse_http_origin(bad)


@pytest.mark.unit
def test_sensitive_local_host_policy() -> None:
    assert is_sensitive_local_host("169.254.169.254", allow_loopback=True)
    assert is_sensitive_local_host("metadata.google.internal", allow_loopback=True)
    assert is_sensitive_local_host("0.0.0.0", allow_loopback=True)
    assert is_sensitive_local_host("::ffff:169.254.169.254", allow_loopback=True)
    assert not is_sensitive_local_host("127.0.0.1", allow_loopback=True)

    assert is_sensitive_local_host("127.0.0.1", allow_loopback=False)
    assert is_sensitive_local_host("localhost", allow_loopback=False)
    assert is_sensitive_local_host("sub.localhost", allow_loopback=False)
    assert is_sensitive_local_host("::1", allow_loopback=False)
    assert is_sensitive_local_host("::ffff:127.0.0.1", allow_loopback=False)
    assert not is_sensitive_local_host("cdn.example.invalid", allow_loopback=False)


@pytest.mark.unit
def test_resolve_file_url_rejects_unsafe_schemes_userinfo_and_local_targets() -> None:
    with pytest.raises(APIError):
        _resolve_file_url("https://ctf.example.invalid", "file:///etc/passwd")
    with pytest.raises(APIError):
        _resolve_file_url("https://ctf.example.invalid", "ftp://files.example.invalid/a.zip")
    with pytest.raises(APIError):
        _resolve_file_url("https://ctf.example.invalid", "https://user:secret@cdn.example.invalid/a.zip")
    with pytest.raises(APIError):
        _resolve_file_url("https://ctf.example.invalid", "http://127.0.0.1:8080/internal.zip")
    with pytest.raises(APIError):
        _resolve_file_url("http://127.0.0.1:8000", "http://169.254.169.254/latest/meta-data/")

    # Network-path reference resolves with base scheme and remains external
    resolved = _resolve_file_url("https://ctf.example.invalid", "//cdn.example.invalid/files/a.zip")
    assert resolved == "https://cdn.example.invalid/files/a.zip"


@pytest.mark.integration
async def test_trusted_origin_receives_auth_while_external_origin_is_isolated(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    external_server = MockCTFdServer()
    await external_server.start()
    try:
        token = "ctfd_canary_auth_secret_0001"
        mock_ctfd_server.challenge_overrides[100] = {
            "id": 100,
            "name": "Auth Isolation",
            "category": "web",
            "value": 100,
            "description": "",
            "files": [
                "/files/local/same.bin",
                f"{mock_ctfd_server.base_url}/files/local/same_abs.bin",
                f"{external_server.base_url}/cdn/public.bin?X-Amz-Signature=SigCanary&ok=1",
            ],
        }
        mock_ctfd_server.queue_response(
            "GET",
            "/files/local/same.bin",
            200,
            raw_body=b"SAME1",
            set_cookies={"ctfd_session": "CookieCanarySecret"},
        )
        mock_ctfd_server.queue_response("GET", "/files/local/same_abs.bin", 200, raw_body=b"SAME2")
        external_server.queue_response("GET", "/cdn/public.bin", 200, raw_body=b"EXT")

        async with CTFdAPIClient(mock_ctfd_server.base_url, token) as api:
            assert api.session is not None
            # Also attach default headers on session to verify external_session does NOT inherit them
            api.session.headers["X-Default-Leak"] = "DefaultHeaderCanary"
            res = await download_challenge_files(api, 100, tmp_path / "out", show_progress=False)
            assert len(res) == 3

        # Positive controls on trusted origin
        trusted_file_reqs = [r for r in mock_ctfd_server.requests if r.path.startswith("/files/")]
        assert len(trusted_file_reqs) == 2
        for req in trusted_file_reqs:
            assert req.headers.get("Authorization") == f"Token {token}"

        # Negative controls on external origin (different port => different origin)
        assert len(external_server.requests) == 1
        ext_req = external_server.requests[0]
        assert "Authorization" not in ext_req.headers
        assert "Cookie" not in ext_req.headers
        assert "Referer" not in ext_req.headers
        assert "X-Default-Leak" not in ext_req.headers
        assert ext_req.cookies == {}
        assert ext_req.query == {"X-Amz-Signature": "SigCanary", "ok": "1"}
    finally:
        await external_server.stop()


@pytest.mark.integration
async def test_redirect_policies_same_origin_cross_origin_chain_and_limits(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    external_server = MockCTFdServer()
    await external_server.start()
    try:
        token = "ctfd_canary_redirect_secret_0002"
        async with CTFdAPIClient(mock_ctfd_server.base_url, token) as api:
            assert api.session is not None
            headers = {"Authorization": f"Token {token}"}

            # 1. Same-origin relative redirect retains Authorization
            mock_ctfd_server.queue_response(
                "GET",
                "/files/redir_same",
                302,
                headers={"Location": "/files/final_same.bin"},
            )
            mock_ctfd_server.queue_response("GET", "/files/final_same.bin", 200, raw_body=b"SAME-REDIR")
            p1 = await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/redir_same",
                tmp_path / "same.bin",
                headers=headers,
            )
            assert p1.read_bytes() == b"SAME-REDIR"
            assert mock_ctfd_server.requests[-1].headers.get("Authorization") == f"Token {token}"

            # 2. Cross-origin redirect strips Authorization, Cookie, and Referer
            mock_ctfd_server.queue_response(
                "GET",
                "/files/redir_ext",
                302,
                headers={"Location": f"{external_server.base_url}/ext/file.bin"},
                set_cookies={"session": "SessionCookieCanary"},
            )
            external_server.queue_response("GET", "/ext/file.bin", 200, raw_body=b"EXT-REDIR")
            p2 = await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/redir_ext",
                tmp_path / "ext.bin",
                headers=headers,
            )
            assert p2.read_bytes() == b"EXT-REDIR"
            ext_req = external_server.requests[-1]
            assert "Authorization" not in ext_req.headers
            assert "Cookie" not in ext_req.headers
            assert "Referer" not in ext_req.headers

            # 3. Redirect chain Trusted -> External -> Trusted does NOT reattach credentials
            mock_ctfd_server.queue_response(
                "GET",
                "/files/bounce_start",
                307,
                headers={"Location": f"{external_server.base_url}/bounce_mid"},
            )
            external_server.queue_response(
                "GET",
                "/bounce_mid",
                302,
                headers={"Location": f"{mock_ctfd_server.base_url}/files/bounce_end.bin"},
            )
            mock_ctfd_server.queue_response("GET", "/files/bounce_end.bin", 200, raw_body=b"BOUNCED")
            p3 = await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/bounce_start",
                tmp_path / "bounce.bin",
                headers=headers,
            )
            assert p3.read_bytes() == b"BOUNCED"
            assert "Authorization" not in mock_ctfd_server.requests[-1].headers

            # 4. Missing Location rejected
            mock_ctfd_server.queue_response("GET", "/files/no_loc", 302, headers={})
            with pytest.raises(APIError, match="Location"):
                await download_file(
                    api.session,
                    f"{mock_ctfd_server.base_url}/files/no_loc",
                    tmp_path / "noloc.bin",
                    headers=headers,
                )

            # 5. Redirect loop rejected
            mock_ctfd_server.queue_response(
                "GET", "/files/loop_a", 302, headers={"Location": "/files/loop_b"}
            )
            mock_ctfd_server.queue_response(
                "GET", "/files/loop_b", 302, headers={"Location": "/files/loop_a"}
            )
            with pytest.raises(APIError, match="[Rr]edirect"):
                await download_file(
                    api.session,
                    f"{mock_ctfd_server.base_url}/files/loop_a",
                    tmp_path / "loop.bin",
                    headers=headers,
                )

            # 6. Excessive redirect hops (> 5) rejected
            for idx in range(6):
                mock_ctfd_server.queue_response(
                    "GET", f"/files/hop_{idx}", 302, headers={"Location": f"/files/hop_{idx + 1}"}
                )
            with pytest.raises(APIError, match="[Rr]edirect"):
                await download_file(
                    api.session,
                    f"{mock_ctfd_server.base_url}/files/hop_0",
                    tmp_path / "hops.bin",
                    headers=headers,
                )

            # 7. Redirect to unsupported scheme or embedded userinfo rejected
            mock_ctfd_server.queue_response(
                "GET", "/files/bad_scheme", 302, headers={"Location": "file:///etc/passwd"}
            )
            with pytest.raises(APIError):
                await download_file(
                    api.session,
                    f"{mock_ctfd_server.base_url}/files/bad_scheme",
                    tmp_path / "badscheme.bin",
                    headers=headers,
                )

            mock_ctfd_server.queue_response(
                "GET",
                "/files/bad_userinfo",
                302,
                headers={"Location": f"http://evil:pass@127.0.0.1:{external_server.port}/x"},
            )
            with pytest.raises(APIError):
                await download_file(
                    api.session,
                    f"{mock_ctfd_server.base_url}/files/bad_userinfo",
                    tmp_path / "badui.bin",
                    headers=headers,
                )
    finally:
        await external_server.stop()


@pytest.mark.integration
async def test_https_to_http_downgrade_redirect_rejected(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Simulate an HTTPS trusted response redirecting to HTTP by patching session.get response
    class _FakeResp:
        status = 302
        headers = {"Location": "http://cdn.example.invalid/file.bin"}
        content = None

        async def __aenter__(self) -> _FakeResp:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

    async with aiohttp.ClientSession() as sess:
        monkeypatch.setattr(sess, "get", lambda *a, **kw: _FakeResp())
        with pytest.raises(APIError, match="downgrade|HTTPS"):
            await download_file(sess, "https://ctf.example.invalid/files/a.bin", tmp_path / "a.bin")


@pytest.mark.integration
async def test_logs_errors_and_archive_password_never_leak_secrets(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", b"hello")

    mock_ctfd_server.challenge_overrides[101] = {
        "id": 101,
        "name": "Secrets Check",
        "category": "misc",
        "value": 50,
        "description": "Password: SuperSecretZipCanaryPassword123",
        "files": [
            "/files/ok.zip",
            f"{mock_ctfd_server.base_url}/files/fail.bin?X-Amz-Signature=SignedUrlSecretCanary&token=QueryTokCanary",
        ],
    }
    mock_ctfd_server.queue_response("GET", "/files/ok.zip", 200, raw_body=buf.getvalue())
    mock_ctfd_server.queue_response("GET", "/files/fail.bin", 403, body="Forbidden")

    cap_console = Console(force_terminal=False, highlight=False, width=120)
    monkeypatch.setattr(file_downloader, "console", cap_console)

    with cap_console.capture() as cap, caplog.at_level(logging.DEBUG):
        async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_secret_token_canary_99") as api:
            await download_challenge_files(api, 101, tmp_path / "sec", show_progress=True, extract=True)

    app_logs = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith("aiohttp.access"))
    output = cap.get() + "\n" + app_logs
    assert "SuperSecretZipCanaryPassword123" not in output
    assert "SignedUrlSecretCanary" not in output
    assert "QueryTokCanary" not in output
    assert "ctfd_secret_token_canary_99" not in output
    assert "arşiv şifresi bulundu" in output
