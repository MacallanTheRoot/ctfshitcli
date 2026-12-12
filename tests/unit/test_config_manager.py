"""Unit tests for src/config_manager.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.config_manager import (
    ConfigManager,
    CTFdConfig,
    WorkspaceConfigError,
    load_from_env,
    load_from_workspace,
    resolve_config,
)


@pytest.mark.unit
def test_ctfd_config_defaults_and_url_normalization() -> None:
    cfg = CTFdConfig(
        ctf_url="https://demo.ctfd.io/challenges?page=1#top",
        ctf_token="  ctfd_dummy_token  ",
    )
    assert cfg.ctf_url == "https://demo.ctfd.io"
    assert cfg.ctf_token == "ctfd_dummy_token"
    assert cfg.poll_interval == 30
    assert cfg.api_timeout == 15
    assert cfg.max_retries == 3
    assert cfg.log_level == "INFO"
    assert cfg.discord_webhook_url is None


@pytest.mark.unit
@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8000",
        "http://127.0.0.1:8000/",
        "https://ctf.example.invalid/login",
    ],
)
def test_ctfd_config_accepts_http_and_https_urls(url: str) -> None:
    cfg = CTFdConfig(ctf_url=url, ctf_token="ctfd_dummy")
    assert cfg.ctf_url.startswith(("http://", "https://"))
    assert not cfg.ctf_url.endswith("/")


@pytest.mark.unit
@pytest.mark.parametrize("bad_url", ["", "ftp://ctf.example.invalid", "ctf.example.invalid"])
def test_ctfd_config_rejects_invalid_url(bad_url: str) -> None:
    with pytest.raises(ValueError):
        CTFdConfig(ctf_url=bad_url, ctf_token="ctfd_dummy")


@pytest.mark.unit
def test_ctfd_config_rejects_empty_token_and_bad_webhook() -> None:
    with pytest.raises(ValueError, match="token"):
        CTFdConfig(ctf_url="https://ctf.example.invalid", ctf_token="   ")
    with pytest.raises(ValueError, match="discord_webhook_url"):
        CTFdConfig(
            ctf_url="https://ctf.example.invalid",
            ctf_token="ctfd_dummy",
            discord_webhook_url="not-a-url",
        )


@pytest.mark.unit
def test_load_from_env_and_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "missing.env"
    with pytest.raises(FileNotFoundError):
        load_from_env(missing)

    env_file = tmp_path / ".env"
    env_file.write_text(
        "CTF_URL=https://ctf.example.invalid/challenges\n"
        "CTF_TOKEN=ctfd_env_dummy_token\n"
        "POLL_INTERVAL=45\n"
        "API_TIMEOUT=20\n"
        "MAX_RETRIES=2\n"
        "LOG_LEVEL=debug\n"
        "FLAG_FORMAT=CTF{}\n",
        encoding="utf-8",
    )
    mgr = load_from_env(env_file)
    assert mgr.ctf_url == "https://ctf.example.invalid"
    assert mgr.api_token == "ctfd_env_dummy_token"
    assert mgr.poll_interval == 45
    assert mgr.api_timeout == 20
    assert mgr.max_retries == 2
    assert mgr.log_level == "DEBUG"
    assert mgr.flag_format == "CTF{}"
    assert mgr.authorization_header["Authorization"] == "Token ctfd_env_dummy_token"


@pytest.mark.unit
def test_load_from_workspace_and_malformed_json(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".ctf_config.json"
    with pytest.raises(FileNotFoundError):
        load_from_workspace(cfg_path)

    cfg_path.write_text("{broken json", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed"):
        load_from_workspace(cfg_path)

    cfg_path.write_text(
        json.dumps(
            {
                "ctf_url": "https://ctf.example.invalid",
                "ctf_token": "ctfd_ws_dummy",
                "ctf_name": "WS Event",
                "poll_interval": 60,
            }
        ),
        encoding="utf-8",
    )
    mgr = load_from_workspace(cfg_path)
    assert isinstance(mgr, ConfigManager)
    assert mgr.ctf_name == "WS Event"
    assert mgr.poll_interval == 60


@pytest.mark.unit
def test_resolve_config_prefers_workspace_over_env(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nested = temp_workspace / "web" / "chal1"
    nested.mkdir(parents=True)
    (nested / ".env").write_text(
        "CTF_URL=https://env.example.invalid\nCTF_TOKEN=ctfd_env_token\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(nested)
    mgr = resolve_config()
    assert mgr.ctf_url == "https://ctf.example.invalid"
    assert mgr.api_token == "ctfd_synthetic_token_0000000000000000"


@pytest.mark.unit
def test_resolve_config_falls_back_to_env_when_no_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    standalone = tmp_path / "standalone"
    standalone.mkdir()
    (standalone / ".env").write_text(
        "CTF_URL=https://env-only.example.invalid\nCTF_TOKEN=ctfd_env_only\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(standalone)
    mgr = resolve_config()
    assert mgr.ctf_url == "https://env-only.example.invalid"


@pytest.mark.unit
def test_resolve_config_legacy_false_max_retries_stays_in_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    ws = tmp_path / "event_a"
    ws.mkdir()
    (ws / ".ctf_config.json").write_text(
        json.dumps(
            {
                "ctf_url": "https://event-a.example.invalid",
                "ctf_token": "ctfd_event_a_token",
                "max_retries": False,
            }
        ),
        encoding="utf-8",
    )
    (ws / ".env").write_text(
        "CTF_URL=https://event-b.example.invalid\nCTF_TOKEN=ctfd_event_b_token\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(ws)
    with caplog.at_level("WARNING"):
        mgr = resolve_config()
    assert mgr.ctf_url == "https://event-a.example.invalid"
    assert mgr.max_retries == 0
    assert "legacy boolean" in caplog.text


@pytest.mark.unit
@pytest.mark.parametrize("bad_val", [True, None, "abc", -1, 11, 2.5])
def test_resolve_config_invalid_workspace_int_does_not_fall_back_to_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_val: object,
) -> None:
    ws = tmp_path / "event_a"
    ws.mkdir()
    (ws / ".ctf_config.json").write_text(
        json.dumps(
            {
                "ctf_url": "https://event-a.example.invalid",
                "ctf_token": "ctfd_event_a_token",
                "max_retries": bad_val,
            }
        ),
        encoding="utf-8",
    )
    env_file = ws / ".env"
    env_file.write_text(
        "CTF_URL=https://event-b.example.invalid\nCTF_TOKEN=ctfd_event_b_token\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(ws)
    with pytest.raises(WorkspaceConfigError, match="max_retries"):
        resolve_config()
    # Explicit --env selection still works
    explicit = load_from_env(env_file)
    assert explicit.ctf_url == "https://event-b.example.invalid"
