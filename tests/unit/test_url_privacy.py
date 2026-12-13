"""Regression tests for credential-bearing URL sanitization across UI, logs, and repr (SEC-03-FU1)."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from click.testing import CliRunner
from rich.console import Console

import ctfshitcli.ui_renderer as ui_renderer
from ctfshitcli.cli import cli
from ctfshitcli.config_manager import ConfigManager, CTFdConfig
from ctfshitcli.security import redact_text, sanitize_url
from ctfshitcli.ui_renderer import render_config_panel, render_workspace_init
from ctfshitcli.workspace_manager import WORKSPACE_CONFIG_FILENAME, update_workspace_config


def _assert_no_canary(text: str, *canaries: str) -> None:
    for canary in canaries:
        assert canary not in text, f"Credential canary leaked: {canary!r}"


@pytest.mark.unit
@pytest.mark.parametrize(
    ("raw_url", "canaries", "must_contain"),
    [
        (
            "https://ctf.example.invalid/challenges",
            (),
            ("https://ctf.example.invalid/challenges",),
        ),
        (
            "http://localhost:8000",
            (),
            ("http://localhost:8000",),
        ),
        (
            "https://user:CanaryPass1@ctf.example.invalid/challenges",
            ("user", "CanaryPass1"),
            ("[REDACTED]@ctf.example.invalid",),
        ),
        (
            "https://CanarySingleUserTok@ctf.example.invalid/api",
            ("CanarySingleUserTok",),
            ("[REDACTED]@ctf.example.invalid",),
        ),
        (
            "https://user:p%40ssCanary2@ctf.example.invalid/?token=tok%3DCanary3&Token=Canary4&TOKEN=Canary5&page=2",
            ("p%40ssCanary2", "tok%3DCanary3", "Canary4", "Canary5"),
            ("[REDACTED]", "page=2"),
        ),
        (
            "https://user:CanaryBadPort@ctf.example.invalid:notaport/?token=CanaryPortTok",
            ("CanaryBadPort", "CanaryPortTok"),
            ("[REDACTED]",),
        ),
        (
            "https://user:CanaryV6@[::1:bad/?token=CanaryV6Tok",
            ("CanaryV6", "CanaryV6Tok"),
            ("[REDACTED]",),
        ),
        (
            "user:CanaryNoScheme@ctf.example.invalid/?token=CanaryNoSchemeTok",
            ("CanaryNoScheme", "CanaryNoSchemeTok"),
            ("[REDACTED]",),
        ),
    ],
)
def test_sanitize_url_and_redact_text_protect_credential_bearing_urls(
    raw_url: str,
    canaries: tuple[str, ...],
    must_contain: tuple[str, ...],
) -> None:
    sanitized = sanitize_url(raw_url)
    for canary in canaries:
        assert canary not in sanitized
    for expected in must_contain:
        assert expected in sanitized

    if raw_url.startswith(("http://", "https://")):
        redacted = redact_text(f"target={raw_url}")
        for canary in canaries:
            assert canary not in redacted


@pytest.mark.unit
def test_rich_forced_terminal_raw_output_sanitizes_urls_and_osc8_hyperlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_console = Console(force_terminal=True, color_system="truecolor", highlight=False, width=120)
    monkeypatch.setattr(ui_renderer, "console", raw_console)

    # Positive control: ordinary URL preserves OSC 8 hyperlink
    with raw_console.capture() as cap_ok:
        render_workspace_init(tmp_path, "Normal CTF", "https://ctf.example.invalid")
    raw_ok = cap_ok.get()
    assert "\x1b]8;" in raw_ok
    assert "https://ctf.example.invalid" in raw_ok

    # Credential-bearing URL in render_workspace_init must NOT raise MarkupError or leak into OSC 8
    cred_init_url = "https://user:CanaryInitPass@ctf.example.invalid/?token=CanaryInitTok"
    with raw_console.capture() as cap_init:
        render_workspace_init(tmp_path, "Cred CTF", cred_init_url)
    raw_init = cap_init.get()
    _assert_no_canary(raw_init, "CanaryInitPass", "CanaryInitTok", "\x1b]8;")
    assert "[REDACTED]" in raw_init
    assert "ctf.example.invalid" in raw_init

    # Credential-bearing URL in CTFdConfig & render_config_panel
    cred_cfg_url = "https://user:CanaryCfgPass@ctf.example.invalid"
    cfg = CTFdConfig(ctf_url=cred_cfg_url, ctf_token="ctfd_canary_panel_secret")
    # Operational URL preserved internally
    assert cfg.ctf_url == cred_cfg_url
    # repr/str sanitized
    _assert_no_canary(f"{cfg!r} {cfg!s}", "CanaryCfgPass", "ctfd_canary_panel_secret")
    assert "[REDACTED]" in repr(cfg)

    mgr = ConfigManager(cfg)
    with raw_console.capture() as cap_cfg:
        render_config_panel(mgr)
    raw_cfg = cap_cfg.get()
    _assert_no_canary(raw_cfg, "CanaryCfgPass", "ctfd_canary_panel_secret", "\x1b]8;")
    assert "[REDACTED]" in raw_cfg
    assert "ctf.example.invalid" in raw_cfg


@pytest.mark.unit
def test_update_workspace_config_sanitizes_ctf_url_in_logs_while_storing_operational_url(
    temp_workspace: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    new_url = "https://user:CanarySetPass@ctf.example.invalid/?token=CanarySetTok"
    with caplog.at_level(logging.INFO):
        canon, written = update_workspace_config("url", new_url, workspace_root=temp_workspace)

    assert canon == "ctf_url"
    assert written == new_url
    _assert_no_canary(caplog.text, "CanarySetPass", "CanarySetTok")
    assert "[REDACTED]" in caplog.text

    stored = json.loads((temp_workspace / WORKSPACE_CONFIG_FILENAME).read_text(encoding="utf-8"))
    assert stored["ctf_url"] == new_url


@pytest.mark.cli
def test_cli_init_and_set_sanitize_credential_bearing_urls(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    init_url = "https://user:CanaryCliInitPass@ctf.example.invalid/?token=CanaryCliInitTok"
    res_init = cli_runner.invoke(
        cli,
        ["init", init_url, "-t", "ctfd_cli_init_tok", "--name", "Url Event"],
    )
    assert res_init.exit_code == 0
    _assert_no_canary(res_init.output, "CanaryCliInitPass", "CanaryCliInitTok")
    assert "[REDACTED]" in res_init.output

    ws = tmp_path / "url-event"
    monkeypatch.chdir(ws)
    set_url = "https://user:CanaryCliSetPass@ctf.example.invalid/?token=CanaryCliSetTok"
    res_set = cli_runner.invoke(cli, ["set", "url", set_url])
    assert res_set.exit_code == 0
    _assert_no_canary(res_set.output, "CanaryCliSetPass", "CanaryCliSetTok")
    assert "[REDACTED]" in res_set.output

    log_text = (tmp_path / "ctf_client.log").read_text(encoding="utf-8") + (ws / "ctf_client.log").read_text(encoding="utf-8")
    _assert_no_canary(log_text, "CanaryCliInitPass", "CanaryCliInitTok", "CanaryCliSetPass", "CanaryCliSetTok")


@pytest.mark.unit
@pytest.mark.parametrize(
    ("raw_url", "canaries", "must_contain"),
    [
        (
            "https://user:p@ssCanaryMulti@ctf.example.invalid:badport/?token=CanaryMultiTok",
            ("p@ssCanaryMulti", "ssCanaryMulti", "CanaryMultiTok"),
            ("[REDACTED]", "ctf.example.invalid"),
        ),
        (
            "https://a@b@CanaryMid@ctf.example.invalid/path",
            ("a@b", "CanaryMid"),
            ("[REDACTED]@ctf.example.invalid/path",),
        ),
        (
            "user:p@ssCanaryNoScheme@ctf.example.invalid/path",
            ("p@ssCanaryNoScheme", "CanaryNoScheme"),
            ("[REDACTED]@ctf.example.invalid/path",),
        ),
        (
            "//user:p@ssCanaryNetPath@ctf.example.invalid:bad/path",
            ("p@ssCanaryNetPath", "CanaryNetPath"),
            ("[REDACTED]@ctf.example.invalid",),
        ),
        (
            "https://cdn.example.invalid/obj?X-Amz-Signature=CanaryAmzSig&X-Amz-Credential=CanaryAmzCred&X-Amz-Security-Token=CanaryAmzSec&X-Goog-Signature=CanaryGoogSig&ok=1",
            ("CanaryAmzSig", "CanaryAmzCred", "CanaryAmzSec", "CanaryGoogSig"),
            ("[REDACTED]", "ok=1"),
        ),
    ],
)
def test_residual_multi_at_and_signed_cdn_url_redaction(
    raw_url: str,
    canaries: tuple[str, ...],
    must_contain: tuple[str, ...],
) -> None:
    sanitized = sanitize_url(raw_url)
    for canary in canaries:
        assert canary not in sanitized
    for expected in must_contain:
        assert expected in sanitized

    if raw_url.startswith(("http://", "https://")):
        redacted = redact_text(f"err={raw_url}")
        for canary in canaries:
            assert canary not in redacted


@pytest.mark.unit
@pytest.mark.parametrize(
    "problematic_url",
    [
        "https://ctf.example.invalid/path\\",
        "https://ctf.example.invalid/a\\b",
        "https://ctf.example.invalid/\x1b]8;;https://evil.invalid\x07",
        "https://ctf.example.invalid/foo\r\nbar",
        "https://ctf.example.invalid/foo\x9cbar",
    ],
)
def test_rich_hyperlink_formatter_rejects_backslashes_and_control_chars(
    problematic_url: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_console = Console(force_terminal=True, color_system="truecolor", highlight=False, width=120)
    monkeypatch.setattr(ui_renderer, "console", raw_console)

    markup = ui_renderer._format_safe_url_markup(problematic_url)
    assert "[link=" not in markup

    with raw_console.capture() as cap:
        raw_console.print(markup)
    raw_out = cap.get()
    assert "\x1b]8;" not in raw_out
    assert "\x07" not in raw_out
    assert "\x9c" not in raw_out
    assert "evil.invalid" not in raw_out or "https://ctf.example.invalid/" in raw_out
