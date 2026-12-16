"""Unit tests for the read-only interactive local challenge browser (`T6.5`)."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from typing import Dict

import pytest
from rich.console import Console

from ctfshitcli import ui_renderer
from ctfshitcli.i18n import language_context
from ctfshitcli.models import OfflineChallengeListResult
from ctfshitcli.offline_cache import CacheMetadata
from ctfshitcli.services import browser as browser_mod
from ctfshitcli.services.browser import BrowserLimits, run_interactive_browser
from ctfshitcli.workspace_manager import add_challenge, init_workspace


def _snapshot_tree(root: Path) -> Dict[str, str]:
    snap: Dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        if p.is_file():
            snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        elif p.is_dir():
            snap[rel + "/"] = "dir"
    return snap


def _make_browser_dataset(ws: Path) -> tuple[OfflineChallengeListResult, Dict[str, str]]:
    secrets = {
        "token": "ctfd_CANARY_BROWSER_TOKEN_7788",
        "flag": "flag{CANARY_BROWSER_FLAG_9900}",
        "desc": "SECRET_CHALLENGE_DESCRIPTION_DO_NOT_SHOW",
        "file_url": "https://files.example.com/secret.zip?token=CANARY_SIGNED_URL",
        "attempt": "flag{CANARY_ATTEMPT_1122}",
    }
    ws.mkdir(parents=True, exist_ok=True)
    init_workspace(ws, "https://ctf.example.com", secrets["token"], "BrowserCTF")
    c1 = add_challenge("web/alpha-sqli", challenge_id=1, points=100, workspace_root=ws)
    meta_path = c1["root"] / ".challenge.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["solved"] = True
    meta["flag"] = secrets["flag"]
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    (c1["root"] / "attempts.json").write_text(
        json.dumps([{"challenge_id": 1, "flag": secrets["attempt"], "result": "correct"}]),
        encoding="utf-8",
    )

    challenges = (
        {
            "id": 1,
            "name": "Alpha SQLi",
            "category": "web",
            "value": 100,
            "description": secrets["desc"],
            "files": [secrets["file_url"]],
            "solved_by_me": True,
            "solved_by_team": True,
        },
        {
            "id": 2,
            "name": "Beta RSA",
            "category": "crypto",
            "value": 250,
            "description": secrets["desc"],
            "files": [],
            "solved_by_me": False,
            "solved_by_team": True,
        },
        {
            "id": 3,
            "name": "Gamma Heap",
            "category": "pwn",
            "value": 400,
            "description": secrets["desc"],
            "files": ["a", "b"],
            "solved_by_me": False,
            "solved_by_team": False,
        },
    )
    res = OfflineChallengeListResult(
        status="ok",
        challenges=challenges,
        cache_meta=CacheMetadata(
            schema_version="1",
            event_origin="https://ctf.example.com:443",
            event_name="BrowserCTF",
            last_sync_at="2026-12-15T12:00:00+00:00",
            snapshot_mode="full",
            row_count=3,
            is_stale=False,
            is_legacy=False,
            team_state="available",
            team_synced_at="2026-12-15T12:00:00+00:00",
        ),
        dataset_total_count=3,
        solved_count=1,
        earned_points=100,
        total_points=750,
    )
    return res, secrets


@pytest.mark.unit
def test_browser_limits_validation() -> None:
    """BrowserLimits rejects booleans and non-positive integers."""
    with pytest.raises(ValueError, match="positive integer"):
        BrowserLimits(page_size=0)
    with pytest.raises(ValueError, match="positive integer"):
        BrowserLimits(max_browsable_records=True)  # type: ignore[arg-type]


@pytest.mark.unit
def test_interactive_browser_navigation_privacy_and_zero_mutations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Interactive browser supports pagination, detail, categories, back, quit without leaks or writes."""
    ws = tmp_path / "ws_browse"
    res, secrets = _make_browser_dataset(ws)
    before_snap = _snapshot_tree(ws)

    buf = io.StringIO()
    test_console = Console(file=buf, force_terminal=False, width=100, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", test_console)
    monkeypatch.setattr(browser_mod, "console", test_console)

    # Page size 2 -> page 1 has Alpha SQLi (1), Beta RSA (2); page 2 has Gamma Heap (3)
    # Flow: next page ('n') -> prev page ('p') -> inspect #1 ('1') -> back ('b') -> categories ('c') -> back ('') -> quit ('q')
    inputs = iter(["n", "p", "1", "b", "c", "", "q"])
    rc = run_interactive_browser(
        res,
        workspace_root=ws,
        limits=BrowserLimits(page_size=2),
        input_fn=lambda _prompt: next(inputs),
        is_tty=True,
    )
    assert rc == 0
    assert _snapshot_tree(ws) == before_snap
    assert not (ws / "ctf_client.log").exists()

    out = buf.getvalue()
    assert "page 1/2" in out
    assert "page 2/2" in out
    assert "Challenge #1 — Alpha SQLi" in out
    assert "web/alpha-sqli (present)" in out
    assert "Read-only local view" in out
    assert "Category & Solved Summary" in out
    assert "Exited local challenge browser" in out

    for secret_val in secrets.values():
        assert secret_val not in out


@pytest.mark.unit
def test_interactive_browser_non_tty_eof_ctrl_c_and_safety_limits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-TTY returns 1, EOF returns 0, Ctrl-C returns 130, invalid/control inputs are bounded."""
    ws = tmp_path / "ws_edge"
    res, _ = _make_browser_dataset(ws)

    buf = io.StringIO()
    test_console = Console(file=buf, force_terminal=False, width=80, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", test_console)
    monkeypatch.setattr(browser_mod, "console", test_console)

    # 1. Non-TTY refusal
    rc_nontty = run_interactive_browser(res, workspace_root=ws, is_tty=False)
    assert rc_nontty == 1
    assert "Interactive Terminal Required" in buf.getvalue()

    # 2. EOF cancellation -> exit 0
    buf.truncate(0)
    buf.seek(0)

    def _eof(_p: str) -> str:
        raise EOFError

    assert run_interactive_browser(res, workspace_root=ws, input_fn=_eof, is_tty=True) == 0
    assert "EOF" in buf.getvalue()

    # 3. Ctrl-C cancellation -> exit 130
    buf.truncate(0)
    buf.seek(0)

    def _ctrl_c(_p: str) -> str:
        raise KeyboardInterrupt

    assert run_interactive_browser(res, workspace_root=ws, input_fn=_ctrl_c, is_tty=True) == 130
    assert "cancelled" in buf.getvalue().lower()

    # 3b. Ctrl-C during rendering -> exit 130
    buf.truncate(0)
    buf.seek(0)

    def _ctrl_c_render(*_args, **_kwargs) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(browser_mod, "_render_list_view", _ctrl_c_render)
    assert run_interactive_browser(res, workspace_root=ws, input_fn=lambda _p: "q", is_tty=True) == 130
    monkeypatch.undo()
    monkeypatch.setattr(ui_renderer, "console", test_console)
    monkeypatch.setattr(browser_mod, "console", test_console)

    # 4. Invalid + control chars hit max_invalid_attempts -> exit 1
    buf.truncate(0)
    buf.seek(0)
    bad_inputs = iter(["bad\x1b[31m", "99", "x"])
    rc_limit = run_interactive_browser(
        res,
        workspace_root=ws,
        limits=BrowserLimits(max_invalid_attempts=3),
        input_fn=lambda _p: next(bad_inputs),
        is_tty=True,
    )
    assert rc_limit == 1
    assert "Interactive Session Ended" in buf.getvalue()


@pytest.mark.unit
def test_interactive_browser_turkish_unicode_ascii_and_truncation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Interactive browser supports Turkish UI, ASCII fallback, and max_browsable_records truncation."""
    ws = tmp_path / "ws_tr"
    res, _ = _make_browser_dataset(ws)

    buf = io.StringIO()
    test_console = Console(file=buf, force_terminal=False, legacy_windows=True, width=70, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", test_console)
    monkeypatch.setattr(browser_mod, "console", test_console)

    inputs = iter(["1", "b", "q"])
    with language_context("tr"):
        rc = run_interactive_browser(
            res,
            workspace_root=ws,
            limits=BrowserLimits(max_browsable_records=2),
            input_fn=lambda _p: next(inputs),
            is_tty=True,
        )
    assert rc == 0
    out = buf.getvalue()
    normalized = " ".join(out.replace("│", " ").split())
    assert "Yerel Soru Tarayıcısı" in normalized
    assert "Soru #1 — Alpha SQLi" in normalized
    assert "tarayıcı sınırı" in normalized
    # Legacy Windows console uses ASCII glyphs, not Unicode box/checkmarks
    assert "✔" not in out
    assert "[+]" in out


@pytest.mark.unit
def test_interactive_browser_displays_retained_team_state_note(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Browser list and detail views surface retained_stale/unavailable team_state cache notes."""
    ws = tmp_path / "ws_notes"
    res, _ = _make_browser_dataset(ws)
    retained_res = OfflineChallengeListResult(
        status="ok",
        challenges=res.challenges,
        cache_meta=CacheMetadata(
            schema_version="1",
            event_origin="https://ctf.example.com:443",
            event_name="BrowserCTF",
            last_sync_at="2026-12-15T12:00:00+00:00",
            snapshot_mode="full",
            row_count=3,
            is_stale=True,
            is_legacy=False,
            team_state="retained_stale",
            team_synced_at="2026-12-14T12:00:00+00:00",
        ),
        dataset_total_count=3,
        solved_count=1,
        earned_points=100,
        total_points=750,
    )

    buf = io.StringIO()
    test_console = Console(file=buf, force_terminal=False, width=100, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", test_console)
    monkeypatch.setattr(browser_mod, "console", test_console)

    inputs = iter(["1", "q"])
    rc = run_interactive_browser(
        retained_res,
        workspace_root=ws,
        input_fn=lambda _p: next(inputs),
        is_tty=True,
    )
    assert rc == 0
    out = buf.getvalue()
    assert "team solves retained/stale" in out


@pytest.mark.unit
def test_browser_detail_empty_category_matches_scaffold_slug(tmp_path: Path) -> None:
    """Empty-string category resolves to `challenge/<slug>` matching pull_all_challenges/add_challenge."""
    ws = tmp_path / "ws_empty_cat"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_CANARY_EMPTY_CAT", "EmptyCatCTF")
    add_challenge("challenge/alpha", challenge_id=1, points=100, workspace_root=ws)
    add_challenge("misc/beta", challenge_id=2, points=100, workspace_root=ws)

    res = OfflineChallengeListResult(status="ok", challenges=())
    detail_empty = browser_mod.build_local_challenge_detail(
        {"id": 1, "name": "Alpha", "category": "", "value": 100, "solved_by_me": False},
        workspace_root=ws,
        result=res,
    )
    assert detail_empty.local_dir_relpath == "challenge/alpha"
    assert detail_empty.local_dir_exists is True

    detail_missing = browser_mod.build_local_challenge_detail(
        {"id": 2, "name": "Beta", "value": 100, "solved_by_me": False},
        workspace_root=ws,
        result=res,
    )
    assert detail_missing.local_dir_relpath == "misc/beta"
    assert detail_missing.local_dir_exists is True
