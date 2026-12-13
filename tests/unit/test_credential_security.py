"""Unit regression tests for T2.1 credential redaction and secure config storage (REG-SEC-03, REG-SEC-06)."""

from __future__ import annotations

import json
import logging
import os
import stat
from pathlib import Path
from typing import Iterator
from unittest.mock import patch

import aiohttp
import pytest

from ctfshitcli.cli import _setup_logging
from ctfshitcli.config_manager import (
    CTFdConfig,
    load_from_env,
    load_from_workspace,
    resolve_config,
)
from ctfshitcli.discord_notifier import send_flag_notification
from ctfshitcli.ui_renderer import console, render_config_panel
from ctfshitcli.workspace_manager import (
    WORKSPACE_CONFIG_FILENAME,
    init_workspace,
    update_workspace_config,
)
from tests.fixtures.helpers import strip_ansi


def _assert_no_canary(text: str, *canaries: str) -> None:
    for canary in canaries:
        assert canary not in text, f"Synthetic credential canary leaked in output: {canary!r}"


@pytest.fixture
def temp_umask() -> Iterator[None]:
    """Ensure os.umask is always restored after permission tests."""
    old_umask = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(old_umask)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("key_alias", "canonical", "old_secret", "new_secret"),
    [
        ("token", "ctf_token", "ctfd_synthetic_token_0000000000000000", "ctfd_canary_new_token_9876543210"),
        ("ctf_token", "ctf_token", "ctfd_synthetic_token_0000000000000000", "s1"),
        ("llm", "llm_api_key", "AIzaSyCanaryOldKey1234567890", "AIzaSyCanaryNewKey0987654321"),
        ("llm_api_key", "llm_api_key", "AIzaSyCanaryOldKey1234567890", "k9"),
        (
            "discord",
            "discord_webhook_url",
            "https://discord.com/api/webhooks/111111111111111111/CanaryOldWebhookSecret",
            "https://discord.com/api/webhooks/222222222222222222/CanaryNewWebhookSecret",
        ),
    ],
)
def test_update_workspace_config_redacts_sensitive_values_and_preserves_internal_data(
    temp_workspace: Path,
    caplog: pytest.LogCaptureFixture,
    key_alias: str,
    canonical: str,
    old_secret: str,
    new_secret: str,
) -> None:
    # Seed initial secret if not ctf_token
    if canonical != "ctf_token":
        update_workspace_config(canonical, old_secret, workspace_root=temp_workspace)

    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        written_key, written_val = update_workspace_config(
            key_alias,
            new_secret,
            workspace_root=temp_workspace,
        )

    assert written_key == canonical
    assert written_val == new_secret

    log_text = caplog.text
    _assert_no_canary(log_text, old_secret, new_secret)
    if len(new_secret) >= 2:
        assert f"{new_secret!r}" not in log_text
    assert "[REDACTED]" in log_text
    assert canonical in log_text

    # Internal stored value must remain exact and unredacted
    cfg = load_from_workspace(temp_workspace / WORKSPACE_CONFIG_FILENAME)
    if canonical == "ctf_token":
        assert cfg.api_token == new_secret
        assert cfg.authorization_header["Authorization"] == f"Token {new_secret}"
    elif canonical == "llm_api_key":
        assert cfg.llm_api_key == new_secret
    else:
        assert cfg.discord_webhook_url == new_secret


@pytest.mark.unit
def test_update_workspace_config_preserves_non_sensitive_logs(
    temp_workspace: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.INFO):
        canon, val = update_workspace_config("timeout", "45", workspace_root=temp_workspace)

    assert (canon, val) == ("api_timeout", 45)
    assert "api_timeout" in caplog.text
    assert "45" in caplog.text


@pytest.mark.unit
def test_setup_logging_redacts_child_loggers_deferred_formatting_and_exceptions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    _setup_logging("DEBUG")
    # Repeated initialization in same CWD should not duplicate handlers
    _setup_logging("DEBUG")

    custom_stream_records: list[str] = []

    class _ListHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            custom_stream_records.append(self.format(record))

    unrelated_handler = _ListHandler()
    root_logger = logging.getLogger()
    root_logger.addHandler(unrelated_handler)
    try:
        tok = "ctfd_canary_child_logger_secret_42"
        ai_key = "AIzaSyCanaryChildLoggerKey99999999"
        webhook = "https://discord.com/api/webhooks/999888777666555444/CanaryChildSecret"
        url_secret = "https://user:CanaryPass99@ctf.example.invalid/api?token=CanaryQueryTok&page=2"

        child_logger = logging.getLogger("ctfshitcli.workspace_manager.test_child")
        child_logger.debug("Authorization: Token %s", tok)
        child_logger.info("Using Gemini key %s and webhook %s", ai_key, webhook)
        child_logger.warning("Connecting to %s", url_secret)
        child_logger.info("Non-sensitive event: challenge_id=7 category=web")

        try:
            raise RuntimeError(f"Upstream rejected Authorization: Bearer {tok} for {webhook}")
        except RuntimeError:
            child_logger.exception("Request failed")

        log_path = tmp_path / "ctf_client.log"
        assert log_path.is_file()
        content = log_path.read_text(encoding="utf-8")

        _assert_no_canary(
            content,
            tok,
            ai_key,
            webhook,
            "CanaryPass99",
            "CanaryQueryTok",
            "CanaryChildSecret",
        )
        assert "[REDACTED]" in content
        assert "Non-sensitive event: challenge_id=7 category=web" in content
        assert "page=2" in content
        assert unrelated_handler in root_logger.handlers
        assert len(custom_stream_records) >= 5
    finally:
        root_logger.removeHandler(unrelated_handler)


@pytest.mark.unit
def test_ctfd_config_repr_and_validation_errors_do_not_leak_secrets(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    tok = "ctfd_canary_repr_secret_12345"
    ai_key = "AIzaSyCanaryReprKey1234567890"
    webhook = "https://discord.com/api/webhooks/123456789012345678/CanaryReprWebhook"

    cfg = CTFdConfig(
        ctf_url="https://user:CanaryUrlPass@ctf.example.invalid/challenges?token=CanaryUrlTok&keep=1",
        ctf_token=tok,
        llm_api_key=ai_key,
        discord_webhook_url=webhook,
    )
    rendered = f"{cfg!r} {cfg!s}"
    _assert_no_canary(rendered, tok, ai_key, webhook)

    with pytest.raises(ValueError) as exc_info:
        CTFdConfig(
            ctf_url="https://ctf.example.invalid",
            ctf_token=tok,
            discord_webhook_url="discord.com/api/webhooks/12345/CanaryInvalidWebhookSecret",
        )
    _assert_no_canary(str(exc_info.value), "CanaryInvalidWebhookSecret", tok)

    bad_ws = tmp_path / "bad_ws"
    bad_ws.mkdir()
    (bad_ws / WORKSPACE_CONFIG_FILENAME).write_text(
        json.dumps(
            {
                "ctf_url": "https://ctf.example.invalid",
                "ctf_token": tok,
                "discord_webhook_url": "not-https://discord.com/api/webhooks/1/CanaryBadWsWebhook",
            }
        ),
        encoding="utf-8",
    )
    (bad_ws / ".env").write_text(
        f"CTF_URL=https://ctf.example.invalid\nCTF_TOKEN={tok}\n",
        encoding="utf-8",
    )
    old_cwd = Path.cwd()
    os.chdir(bad_ws)
    try:
        with caplog.at_level(logging.WARNING):
            mgr = resolve_config()
        assert mgr.api_token == tok
        _assert_no_canary(caplog.text, "CanaryBadWsWebhook", tok)
    finally:
        os.chdir(old_cwd)


@pytest.mark.unit
def test_load_from_env_validation_error_redacts_secrets(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "CTF_URL=https://ctf.example.invalid\n"
        "CTF_TOKEN=ctfd_canary_env_secret\n"
        "DISCORD_WEBHOOK_URL=ftp://discord.com/api/webhooks/111/CanaryEnvWebhookSecret\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as exc_info:
        load_from_env(env_file)
    _assert_no_canary(str(exc_info.value), "CanaryEnvWebhookSecret", "ctfd_canary_env_secret")


@pytest.mark.unit
@pytest.mark.parametrize("secret", ["s1", "ctfd_canary_panel_token_0123456789"])
def test_render_config_panel_redacts_short_and_long_tokens(secret: str) -> None:
    cfg = CTFdConfig(ctf_url="https://ctf.example.invalid", ctf_token=secret)
    from ctfshitcli.config_manager import ConfigManager

    mgr = ConfigManager(cfg)
    with console.capture() as cap:
        render_config_panel(mgr)
    out = strip_ansi(cap.get())
    _assert_no_canary(out, secret)
    assert "[REDACTED]" in out


@pytest.mark.unit
async def test_discord_notifier_network_error_redacts_webhook_url(
    caplog: pytest.LogCaptureFixture,
) -> None:
    webhook = "https://discord.com/api/webhooks/1234567890/CanaryDiscordErrorSecret"

    class _FailingSession:
        async def __aenter__(self) -> _FailingSession:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        def post(self, *args: object, **kwargs: object) -> object:
            raise aiohttp.ClientError(f"Cannot connect to {webhook}")

    with patch("ctfshitcli.discord_notifier.aiohttp.ClientSession", return_value=_FailingSession()):
        with caplog.at_level(logging.WARNING):
            await send_flag_notification(
                webhook_url=webhook,
                challenge_name="test-chal",
                challenge_id=1,
                category="web",
                points=100,
                flag="flag{synthetic}",
            )

    _assert_no_canary(caplog.text, webhook, "CanaryDiscordErrorSecret")
    assert "[REDACTED]" in caplog.text


@pytest.mark.unit
def test_config_file_created_with_0600_under_permissive_umask(
    tmp_path: Path,
    temp_umask: None,
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX file mode test")

    os.umask(0o000)
    ws = tmp_path / "ws_umask"
    ws.mkdir()
    cfg_path = init_workspace(
        path=ws,
        ctf_url="https://ctf.example.invalid",
        ctf_token="ctfd_canary_perm_token",
        ctf_name="Perm CTF",
    )
    mode = stat.S_IMODE(cfg_path.stat().st_mode)
    assert mode == 0o600

    # Loose existing file must be tightened to 0600 on update while preserving unrelated data
    os.chmod(cfg_path, 0o644)
    update_workspace_config("timeout", "60", workspace_root=ws)
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600
    loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert loaded["ctf_name"] == "Perm CTF"
    assert loaded["ctf_token"] == "ctfd_canary_perm_token"
    assert loaded["api_timeout"] == 60


@pytest.mark.unit
def test_config_storage_rejects_symlinks_and_non_regular_files(tmp_path: Path) -> None:
    outside_sentinel = tmp_path / "outside_sentinel.txt"
    outside_sentinel.write_text("DO_NOT_OVERWRITE", encoding="utf-8")

    # 1. Symlink at .ctf_config.json rejected by init_workspace (even with force=True)
    ws1 = tmp_path / "ws_symlink_init"
    ws1.mkdir()
    try:
        (ws1 / WORKSPACE_CONFIG_FILENAME).symlink_to(outside_sentinel)
    except OSError:
        pytest.skip("Symlink creation not permitted in this environment")

    with pytest.raises(ValueError, match="symlink|regular"):
        init_workspace(ws1, "https://ctf.example.invalid", "ctfd_canary", force=True)
    assert outside_sentinel.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"

    # 2. Dangling symlink rejected
    ws2 = tmp_path / "ws_dangling"
    ws2.mkdir()
    (ws2 / WORKSPACE_CONFIG_FILENAME).symlink_to(tmp_path / "does_not_exist.json")
    with pytest.raises(ValueError, match="symlink|regular"):
        init_workspace(ws2, "https://ctf.example.invalid", "ctfd_canary", force=True)

    # 3. Symlink rejected by update_workspace_config and load_from_workspace
    with pytest.raises(ValueError, match="symlink|regular"):
        update_workspace_config("timeout", "25", workspace_root=ws1)
    with pytest.raises(ValueError, match="symlink|regular"):
        load_from_workspace(ws1 / WORKSPACE_CONFIG_FILENAME)
    assert outside_sentinel.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"

    # 4. Directory at .ctf_config.json rejected safely
    ws3 = tmp_path / "ws_dir"
    ws3.mkdir()
    (ws3 / WORKSPACE_CONFIG_FILENAME).mkdir()
    with pytest.raises(ValueError, match="regular"):
        update_workspace_config("timeout", "25", workspace_root=ws3)


@pytest.mark.unit
def test_failed_config_write_cleans_temp_files_and_preserves_existing_data(
    temp_workspace: Path,
) -> None:
    cfg_path = temp_workspace / WORKSPACE_CONFIG_FILENAME
    original_bytes = cfg_path.read_bytes()

    with patch("os.replace", side_effect=OSError("simulated replace failure")):
        with pytest.raises(OSError, match="simulated replace failure"):
            update_workspace_config("timeout", "99", workspace_root=temp_workspace)

    assert cfg_path.read_bytes() == original_bytes
    leftover_tmps = list(temp_workspace.glob("*.tmp"))
    assert leftover_tmps == []
