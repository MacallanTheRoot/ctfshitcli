"""Negative and positive controls for test network and environment isolation."""

from __future__ import annotations

import os
import socket

import pytest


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
