"""Shared pytest fixtures and isolation guards for CtfShitCli tests."""

from __future__ import annotations

import logging
import os
import socket
from pathlib import Path
from typing import Any, AsyncIterator, Dict

import pytest
from click.testing import CliRunner

from ctfshitcli.workspace_manager import init_workspace
from tests.fixtures.mock_ctfd_server import MockCTFdServer
from tests.fixtures.mock_gemini_server import MockGeminiServer

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}

_ISOLATED_ENV_VARS = (
    "CTF_URL",
    "CTF_TOKEN",
    "POLL_INTERVAL",
    "API_TIMEOUT",
    "MAX_RETRIES",
    "LOG_LEVEL",
    "DISCORD_WEBHOOK_URL",
    "DISCORD_INCLUDE_FLAG",
    "LLM_API_KEY",
    "FLAG_FORMAT",
    "CTF_LANG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)

_REAL_CONNECT = socket.socket.connect
_REAL_CONNECT_EX = socket.socket.connect_ex
_REAL_SENDTO = socket.socket.sendto
_REAL_CREATE_CONNECTION = socket.create_connection
_REAL_GETADDRINFO = socket.getaddrinfo


def _extract_host(address: Any) -> str | None:
    if isinstance(address, tuple) and len(address) >= 1:
        return str(address[0])
    return None


def _assert_loopback_host(host: str | None, target: Any) -> None:
    if host not in LOOPBACK_HOSTS:
        raise RuntimeError(f"Blocked outbound network access in tests: {target!r}")


def _collect_file_log_handlers() -> set[logging.FileHandler]:
    """Return all FileHandler instances currently attached to root and named loggers."""
    handlers: set[logging.FileHandler] = set()
    loggers: list[logging.Logger] = [logging.getLogger()]
    for entry in logging.Logger.manager.loggerDict.values():
        if isinstance(entry, logging.Logger):
            loggers.append(entry)

    for log in loggers:
        for handler in log.handlers:
            if isinstance(handler, logging.FileHandler):
                handlers.add(handler)
    return handlers


def _close_new_file_log_handlers(pre_existing: set[logging.FileHandler]) -> None:
    """Close and detach only newly added non-pytest FileHandlers from loggers."""
    loggers: list[logging.Logger] = [logging.getLogger()]
    for entry in logging.Logger.manager.loggerDict.values():
        if isinstance(entry, logging.Logger):
            loggers.append(entry)

    for log in loggers:
        for handler in list(log.handlers):
            if (
                isinstance(handler, logging.FileHandler)
                and handler not in pre_existing
                and not type(handler).__module__.startswith("_pytest.")
            ):
                log.removeHandler(handler)
                try:
                    handler.close()
                except Exception:
                    pass


def _restore_isolated_env(saved_env: dict[str, str | None]) -> None:
    """Restore exact original presence and values for isolated environment variables."""
    for env_var, original in saved_env.items():
        if original is None:
            os.environ.pop(env_var, None)
        else:
            os.environ[env_var] = original


@pytest.fixture(autouse=True)
def block_external_network() -> Any:
    """Prevent accidental outbound network connections; allow loopback and AF_UNIX only."""

    def guarded_connect(self: socket.socket, address: Any) -> Any:
        if self.family != getattr(socket, "AF_UNIX", -1):
            _assert_loopback_host(_extract_host(address), address)
        return _REAL_CONNECT(self, address)

    def guarded_connect_ex(self: socket.socket, address: Any) -> int:
        if self.family != getattr(socket, "AF_UNIX", -1):
            _assert_loopback_host(_extract_host(address), address)
        return _REAL_CONNECT_EX(self, address)

    def guarded_sendto(self: socket.socket, data: Any, *args: Any) -> int:
        if self.family != getattr(socket, "AF_UNIX", -1) and args:
            address = args[-1]
            _assert_loopback_host(_extract_host(address), address)
        return _REAL_SENDTO(self, data, *args)

    def guarded_create_connection(
        address: tuple[str, int],
        timeout: float | None = None,
        source_address: tuple[str, int] | None = None,
    ) -> socket.socket:
        _assert_loopback_host(address[0], address)
        return _REAL_CREATE_CONNECTION(address, timeout=timeout, source_address=source_address)

    def guarded_getaddrinfo(
        host: Any,
        port: Any,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> Any:
        if host is not None and str(host) not in LOOPBACK_HOSTS:
            raise RuntimeError(f"Blocked outbound network access in tests: {host!r}")
        return _REAL_GETADDRINFO(host, port, family, type, proto, flags)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(socket.socket, "connect", guarded_connect)
        mp.setattr(socket.socket, "connect_ex", guarded_connect_ex)
        mp.setattr(socket.socket, "sendto", guarded_sendto)
        mp.setattr(socket, "create_connection", guarded_create_connection)
        mp.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
        yield


@pytest.fixture(autouse=True)
def isolate_test_environment(tmp_path: Path) -> Any:
    """Isolate HOME/XDG/CWD, strip real CTF & proxy env vars, and clean up file log handlers."""
    home_dir = tmp_path / "home"
    work_dir = tmp_path / "work"
    home_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("HOME", str(home_dir))
        mp.setenv("XDG_CONFIG_HOME", str(home_dir / ".config"))
        mp.setenv("XDG_DATA_HOME", str(home_dir / ".local" / "share"))
        mp.setenv("XDG_CACHE_HOME", str(home_dir / ".cache"))
        mp.setenv("XDG_STATE_HOME", str(home_dir / ".local" / "state"))
        mp.setenv("NO_COLOR", "1")
        mp.setenv("COLUMNS", "120")
        mp.setenv("TERM", "dumb")

        saved_env: dict[str, str | None] = {var: os.environ.get(var) for var in _ISOLATED_ENV_VARS}
        for env_var in _ISOLATED_ENV_VARS:
            os.environ.pop(env_var, None)

        mp.chdir(work_dir)
        pre_existing_handlers = _collect_file_log_handlers()
        try:
            yield
        finally:
            _close_new_file_log_handlers(pre_existing_handlers)
            _restore_isolated_env(saved_env)


@pytest.fixture
def synthetic_credentials() -> Dict[str, str]:
    """Explicit synthetic credentials for tests (never real tokens)."""
    return {
        "ctf_url": "https://ctf.example.invalid",
        "ctf_token": "ctfd_synthetic_token_0000000000000000",
        "ctf_name": "Synthetic CTF",
    }


@pytest.fixture
def temp_workspace(tmp_path: Path, synthetic_credentials: Dict[str, str]) -> Path:
    """Create an initialized synthetic CTF workspace in tmp_path."""
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    init_workspace(
        path=ws,
        ctf_url=synthetic_credentials["ctf_url"],
        ctf_token=synthetic_credentials["ctf_token"],
        ctf_name=synthetic_credentials["ctf_name"],
    )
    return ws


@pytest.fixture
def cli_runner() -> CliRunner:
    """Return a Click CliRunner instance."""
    return CliRunner()


@pytest.fixture
async def mock_ctfd_server() -> AsyncIterator[MockCTFdServer]:
    """Start and reliably tear down a local loopback MockCTFdServer."""
    server = MockCTFdServer()
    await server.start()
    try:
        yield server
    finally:
        await server.stop()


@pytest.fixture
async def mock_gemini_server() -> AsyncIterator[MockGeminiServer]:
    """Start and reliably tear down a local loopback MockGeminiServer."""
    server = MockGeminiServer()
    await server.start()
    try:
        yield server
    finally:
        await server.stop()
