"""Targeted regression tests for Phase 2C security audit remediations."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from ctfshitcli import ui_renderer
from ctfshitcli.hint_manager import HintManager, render_hint_unlocked, render_hints_table
from ctfshitcli.security import parse_http_origin
from ctfshitcli.submission_history import render_submission_history as render_history_table
from tests.fixtures.helpers import strip_ansi

# ── SEC-04-FU1: Mixed-radix IPv4 hostname rejection ───────────────────────────


@pytest.mark.unit
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.0x1/f",
        "http://127.0x0.0.1/f",
        "http://169.254.0xa9.254/f",
        "http://169.254.0xa9fe/f",
        "http://127.01/f",
        "http://0x7f.0.0.1/f",
        "http://169.254.0251.254/f",
        "http://0177.0.0.1/f",
        "http://2130706433/f",
        "http://127..0.1/f",
    ],
)
def test_sec04_fu1_rejects_mixed_radix_and_non_canonical_ipv4(url: str) -> None:
    with pytest.raises(ValueError):
        parse_http_origin(url, allow_userinfo=False)


@pytest.mark.unit
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/f",
        "https://[::1]/f",
        "https://ctf.example.com/f",
        "https://0xdeadbeef.example.com/f",
    ],
)
def test_sec04_fu1_preserves_canonical_hosts(url: str) -> None:
    origin = parse_http_origin(url, allow_userinfo=False)
    assert origin.host


# ── PR5-RES-1/2/3: AI privacy short secrets, exclusion order, root identity ───


@pytest.mark.unit
def test_pr6_4898168420_tree_panel_labels_not_double_interpreted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evil_dir = tmp_path / "[link=evil]"
    evil_chal = evil_dir / "[bold red]INJECT"
    evil_chal.mkdir(parents=True)

    term_console = Console(force_terminal=True, color_system="truecolor", width=120)
    with monkeypatch.context() as mp:
        mp.setattr(ui_renderer, "console", term_console)
        with term_console.capture() as cap_init:
            ui_renderer.render_workspace_init(evil_dir, "Event", "https://ctf.example.invalid")
        with term_console.capture() as cap_chal:
            ui_renderer.render_challenge_added(evil_chal, {"meta": evil_chal / ".challenge.json"})

    init_raw = cap_init.get()
    init_plain = strip_ansi(init_raw)
    assert ";evil" not in init_raw
    assert "evil\x1b\\" not in init_raw
    assert "[link=evil]/" in init_plain

    chal_raw = cap_chal.get()
    chal_plain = strip_ansi(chal_raw)
    assert "\x1b]8;" not in chal_raw
    panel_part = chal_plain.split("  cd ", 1)[0]
    assert "[link=evil]/" in panel_part
    assert "[bold red]INJECT/" in panel_part


# ── SEC-08: Rich markup escaping & control-char stripping ─────────────────────


@pytest.mark.unit
def test_sec08_rich_renderers_escape_markup_and_strip_control_chars() -> None:
    payload_name = "[bold red]INJECT[/bold red]\x1b[31m\x07"
    payload_cat = "[red]CAT[/red]\x07"
    payload_msg = "[italic]MSG[/italic]\x1b[31m\x07"

    with ui_renderer.console.capture() as cap:
        ui_renderer.render_challenges_table(
            [{"id": 1, "name": payload_name, "category": payload_cat, "value": 100, "solved_by_me": False}]
        )
        ui_renderer.render_flag_result(1, payload_name, False, payload_msg, False, status="[red]err[/red]")
        ui_renderer.render_error("[red]ERR[/red]\x07", "[blue]DET[/blue]\x1b[31m")
        ui_renderer.render_scoreboard_table([{"name": payload_name, "score": 10, "solves": []}])
        render_hints_table([{"id": 9, "cost": 5, "content": "[red]HINT[/red]\x07"}], payload_name)
        render_hint_unlocked({"id": 9, "cost": 5, "content": "[red]HINT[/red]\x07"})
        render_history_table(
            [{"result": "incorrect", "flag": payload_name, "source": "submit", "submitted_at": "2026-01-01T00:00:00", "message": payload_msg}],
            1,
            challenge_name=payload_name,
        )

    out = cap.get()
    plain = strip_ansi(out)
    assert "\x07" not in out
    assert "[bold red]INJECT[/bold red]" in plain
    assert "[red]CAT[/red]" in plain
    assert "[italic]MSG[/italic]" in plain
    assert "[red]ERR[/red]" in plain
    assert "[blue]DET[/blue]" in plain
    assert "[red]HINT[/red]" in plain


@pytest.mark.unit
@pytest.mark.asyncio
async def test_sec08_hint_manager_instance_calls_escape_output(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeAPI:
        async def get_challenge(self, cid: int) -> dict[str, Any]:
            return {"name": "[red]Chal[/red]\x07"}

        async def get_hints(self, cid: int) -> list[dict[str, Any]]:
            return [{"id": 1, "cost": 10, "content": "[red]SecretHint[/red]\x07"}]

    hm = HintManager(_FakeAPI())  # type: ignore[arg-type]
    with ui_renderer.console.capture() as cap:
        await hm.list_hints(1)
    plain = strip_ansi(cap.get())
    assert "[red]Chal[/red]" in plain
    assert "[red]SecretHint[/red]" in plain
    assert "\x07" not in cap.get()


# ── SEC-10: Script overwrite protection & safe template patterns ──────────────
