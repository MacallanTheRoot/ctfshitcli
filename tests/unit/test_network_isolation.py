"""Negative and positive controls for test network and environment isolation."""

from __future__ import annotations

import logging
import os
import socket
from pathlib import Path

import pytest

from tests.conftest import (
    _close_new_file_log_handlers,
    _collect_file_log_handlers,
    _restore_isolated_env,
)


@pytest.mark.unit
def test_external_dns_resolution_is_blocked() -> None:
    with pytest.raises(RuntimeError, match="Blocked outbound network access"):
        socket.getaddrinfo("example.com", 443)


@pytest.mark.unit
def test_external_socket_connect_is_blocked() -> None:
    with pytest.raises(RuntimeError, match="Blocked outbound network access"):
        socket.create_connection(("93.184.216.34", 80), timeout=1)


@pytest.mark.unit
def test_external_udp_sendto_is_blocked() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        with pytest.raises(RuntimeError, match="Blocked outbound network access"):
            sock.sendto(b"ping", ("93.184.216.34", 53))


@pytest.mark.unit
def test_loopback_socket_bind_is_allowed() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        host, port = sock.getsockname()
        assert host == "127.0.0.1"
        assert port > 0


@pytest.mark.unit
def test_sensitive_and_proxy_env_vars_are_isolated() -> None:
    for var in ("CTF_TOKEN", "CTF_URL", "DISCORD_WEBHOOK_URL", "LLM_API_KEY", "HTTP_PROXY", "HTTPS_PROXY"):
        assert var not in os.environ


@pytest.mark.unit
def test_file_log_handler_cleanup_preserves_preexisting_handlers(tmp_path: Path) -> None:
    test_logger = logging.getLogger("test.isolation.handlers")
    pre_existing_handler = logging.FileHandler(tmp_path / "preexisting.log", encoding="utf-8")
    new_handler = logging.FileHandler(tmp_path / "app.log", encoding="utf-8")
    test_logger.addHandler(pre_existing_handler)
    try:
        pre_existing = _collect_file_log_handlers()
        assert pre_existing_handler in pre_existing

        test_logger.addHandler(new_handler)
        _close_new_file_log_handlers(pre_existing)

        assert pre_existing_handler in test_logger.handlers
        assert pre_existing_handler.stream is not None
        assert not pre_existing_handler.stream.closed
        assert new_handler not in test_logger.handlers
        assert new_handler.stream is None
    finally:
        test_logger.removeHandler(pre_existing_handler)
        pre_existing_handler.close()
        test_logger.removeHandler(new_handler)
        new_handler.close()


@pytest.mark.unit
def test_restore_isolated_env_removes_originally_absent_and_restores_present() -> None:
    saved = {"POLL_INTERVAL": None, "CTF_URL": "https://original.example.invalid"}
    os.environ["POLL_INTERVAL"] = "45"
    os.environ["CTF_URL"] = "https://mutated.example.invalid"

    _restore_isolated_env(saved)

    assert "POLL_INTERVAL" not in os.environ
    assert os.environ["CTF_URL"] == "https://original.example.invalid"


@pytest.mark.unit
def test_monkeypatch_undo_in_test_does_not_disable_autouse_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initial_home = os.environ["HOME"]
    initial_cwd = os.getcwd()

    monkeypatch.setenv("CTF_TOKEN", "temporary_dummy")
    monkeypatch.undo()

    assert os.environ["HOME"] == initial_home
    assert os.getcwd() == initial_cwd
    with pytest.raises(RuntimeError, match="Blocked outbound network access"):
        socket.getaddrinfo("example.com", 443)
    with pytest.raises(RuntimeError, match="Blocked outbound network access"):
        socket.create_connection(("93.184.216.34", 80), timeout=1)
