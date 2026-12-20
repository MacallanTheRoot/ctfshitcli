"""Unit tests for src/config_manager.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ctfshitcli.config_manager import (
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


@pytest.mark.unit
def test_config_source_precedence_and_pr9_review3_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Reproduce and verify PR #9 Review #3 configuration findings:
    - 4905335706: Missing explicit --env fails without falling back to exported CTF_URL.
    - 4905335712: Blank CTF_URL= in explicit .env fails without falling back to exported CTF_URL.
    - 4905335714: Incomplete workspace with valid ctf_url does not silently switch to .env Event B.
    - 4905335715: JSON null in .ctf_config.json raises WorkspaceConfigError.
    """
    from ctfshitcli.config_manager import resolve_event_url

    monkeypatch.setenv("CTF_URL", "https://exported.example.invalid")
    monkeypatch.setenv("CTF_TOKEN", "ctfd_exported_tok")

    # 1. 4905335706: Missing explicit --env
    missing_env = tmp_path / "does_not_exist.env"
    with pytest.raises(FileNotFoundError):
        resolve_event_url(env_path=missing_env)
    with pytest.raises(FileNotFoundError):
        resolve_config(env_path=missing_env)

    # 2. 4905335712: Explicit .env with blank CTF_URL=
    blank_env = tmp_path / "blank_url.env"
    blank_env.write_text("CTF_URL=\nCTF_TOKEN=ctfd_env_tok\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must not be empty"):
        resolve_event_url(env_path=blank_env)
    with pytest.raises(ValueError, match="Configuration validation failed"):
        resolve_config(env_path=blank_env)

    # 3. 4905335714: Workspace has valid ctf_url (Event A) but missing ctf_token; .env has Event B
    ws_incomplete = tmp_path / "incomplete_ws"
    ws_incomplete.mkdir()
    (ws_incomplete / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": "https://event-a.example.invalid", "ctf_name": "EventA"}),
        encoding="utf-8",
    )
    (ws_incomplete / ".env").write_text(
        "CTF_URL=https://event-b.example.invalid\nCTF_TOKEN=ctfd_b_tok\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(ws_incomplete)
    assert resolve_event_url() == "https://event-a.example.invalid"
    with pytest.raises(WorkspaceConfigError):
        resolve_config()

    # 4. 4905335715: Workspace JSON literal null or non-object raises WorkspaceConfigError
    (ws_incomplete / ".ctf_config.json").write_text("null", encoding="utf-8")
    with pytest.raises(WorkspaceConfigError, match="expected JSON object, got null"):
        resolve_event_url()
    with pytest.raises(WorkspaceConfigError, match="expected JSON object, got null"):
        resolve_config()

    (ws_incomplete / ".ctf_config.json").write_text("[]", encoding="utf-8")
    with pytest.raises(WorkspaceConfigError, match="expected JSON object, got list"):
        resolve_event_url()


@pytest.mark.unit
@pytest.mark.parametrize(
    ("field", "bad_val"),
    [
        ("poll_interval", "4"),
        ("poll_interval", "3601"),
        ("poll_interval", "abc"),
        ("api_timeout", "0"),
        ("api_timeout", "121"),
        ("max_retries", "-1"),
        ("max_retries", "11"),
        ("log_level", "TRACE"),
        ("flag_format", "INVALID"),
        ("flag_format", "{}"),
        ("discord_webhook_url", "http://discord.com/api/webhooks/1/a"),
        ("discord_include_flag", "maybe"),
    ],
)
def test_config_validation_rejects_invalid_env_and_workspace_values(
    tmp_path: Path,
    field: str,
    bad_val: str,
) -> None:
    env_key = field.upper()
    env_file = tmp_path / "bad.env"
    env_file.write_text(
        f"CTF_URL=https://ctf.example.invalid\nCTF_TOKEN=ctfd_tok\n{env_key}={bad_val}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_from_env(env_file)


@pytest.mark.unit
def test_tokenless_default_fallback_uses_one_workspace_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ctfshitcli import config_manager

    origin = "https://same.example.invalid"
    config_path = tmp_path / ".ctf_config.json"
    config_path.write_text("{}", encoding="utf-8")
    (tmp_path / ".env").write_text(
        f"CTF_URL={origin}\nCTF_TOKEN=synthetic_fixture\n", encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    snapshots = [
        {"ctf_url": origin, "discord_include_flag": False},
        {"ctf_url": "https://changed.example.invalid", "discord_include_flag": False},
    ]

    def read_snapshot(path: Path) -> dict[str, str | bool]:
        assert path == config_path
        return snapshots.pop(0)

    monkeypatch.setattr(config_manager, "_read_workspace_raw_dict", read_snapshot)
    result = resolve_config()

    assert len(snapshots) == 1
    assert result.ctf_url == origin
    assert result.discord_include_flag is False


@pytest.mark.unit
@pytest.mark.parametrize("workspace_credentials", [{}, {"ctf_token": "ctfd_tok"}], ids=["tokenless", "token"])
def test_resolve_config_blocks_privacy_downgrade_and_invalid_ws_url_raises_ws_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    workspace_credentials: dict[str, str],
) -> None:
    """PR #10 CodeRabbit 4905761053 & 4905761050."""
    # 1. Invalid workspace URL raises WorkspaceConfigError (not plain ValueError)
    ws_bad_url = tmp_path / "ws_bad_url"
    ws_bad_url.mkdir()
    (ws_bad_url / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": "https://", "ctf_token": "ctfd_tok"}),
        encoding="utf-8",
    )
    monkeypatch.chdir(ws_bad_url)
    with pytest.raises(WorkspaceConfigError):
        resolve_config()

    # 2. Invalid workspace setting with discord_include_flag=false must NOT fall back to .env default True
    ws_priv = tmp_path / "ws_priv"
    ws_priv.mkdir()
    (ws_priv / ".ctf_config.json").write_text(
        json.dumps(
            {
                "ctf_url": "https://ctf.example.invalid",
                **workspace_credentials,
                "flag_format": "BAD",
                "discord_include_flag": False,
            }
        ),
        encoding="utf-8",
    )
    (ws_priv / ".env").write_text(
        "CTF_URL=https://ctf.example.invalid\nCTF_TOKEN=ctfd_tok\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(ws_priv)
    with pytest.raises(WorkspaceConfigError):
        resolve_config()
