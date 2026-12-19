"""Unit tests for the isolated read-only Rich local TUI prototype (`T7.1`)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict

import pytest
from rich.console import Console

from ctfshitcli import local_tui
from ctfshitcli.i18n import validate_catalogue_completeness
from ctfshitcli.local_tui import TUILimits, run_local_tui
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.workspace_manager import add_challenge, init_workspace

REPO_SRC = str(Path(__file__).resolve().parents[2] / "src")


def _snapshot_tree(root: Path) -> Dict[str, str]:
    snap: Dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        if rel in ("ctf_cache.db-shm", "ctf_cache.db-wal"):
            continue
        if p.is_file():
            snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        elif p.is_dir():
            snap[rel + "/"] = "dir"
    return snap


def _setup_tui_workspace(ws: Path) -> Dict[str, str]:
    secrets = {
        "token": "ctfd_CANARY_TUI_TOKEN_8899",
        "flag": "flag{CANARY_TUI_FLAG_4455}",
        "desc": "SECRET_TUI_DESC_DO_NOT_LEAK",
    }
    ws.mkdir(parents=True, exist_ok=True)
    url = "https://tui.example.com"
    origin = canonical_event_origin(url)
    init_workspace(ws, url, secrets["token"], "TUICTF")
    c1 = add_challenge("web/alpha-sqli", challenge_id=1, points=100, workspace_root=ws)
    meta = json.loads((c1["root"] / ".challenge.json").read_text(encoding="utf-8"))
    meta["solved"] = True
    meta["flag"] = secrets["flag"]
    (c1["root"] / ".challenge.json").write_text(json.dumps(meta), encoding="utf-8")

    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [
                {
                    "id": 1,
                    "name": "Alpha SQLi",
                    "category": "web",
                    "value": 100,
                    "description": secrets["desc"],
                    "solved_by_me": True,
                },
                {
                    "id": 2,
                    "name": "Beta RSA",
                    "category": "crypto",
                    "value": 250,
                    "description": secrets["desc"],
                    "solved_by_me": False,
                },
                {
                    "id": 3,
                    "name": "Gamma Heap",
                    "category": "pwn",
                    "value": 400,
                    "description": secrets["desc"],
                    "solved_by_me": False,
                },
            ],
            solved_team_ids={1, 2},
            event_origin=origin,
            event_name="TUICTF",
        )
    return secrets


@pytest.mark.unit
def test_tui_limits_and_i18n_completeness() -> None:
    """TUILimits validates positive ints and EN/TR catalogue stays complete."""
    with pytest.raises(ValueError, match="positive integer"):
        TUILimits(page_size=0)
    with pytest.raises(ValueError, match="positive integer"):
        TUILimits(max_session_turns=False)  # type: ignore[arg-type]
    assert validate_catalogue_completeness() == ()


@pytest.mark.unit
def test_local_tui_navigation_search_filter_l10n_and_privacy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Local TUI navigates all tabs, filters/searches, toggles EN/TR, and leaks zero secrets."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    ws = tmp_path / "ws_tui"
    secrets = _setup_tui_workspace(ws)
    before_snap = _snapshot_tree(ws)

    buf = io.StringIO()
    con = Console(file=buf, force_terminal=False, width=100, color_system=None)

    # Flow:
    # overview -> '2' (challenges) -> '3' (detail Gamma Heap #3!) -> 'b' -> 'f' (unsolved)
    # -> '/' then 'RSA' -> '1' (detail Beta RSA) -> 'b' -> '3' (profiles, out of range on filtered 1 item)
    # -> '4' (diagnostics) -> '5' (docs) -> 'l' (TR) -> '1' (overview TR) -> 'q'
    inputs = iter(["2", "3", "b", "f", "/", "RSA", "1", "b", "3", "4", "5", "6", "l", "1", "q"])
    rc = run_local_tui(
        ws,
        lang="en",
        limits=TUILimits(page_size=5),
        console=con,
        input_fn=lambda _p: next(inputs),
        is_tty=True,
    )
    assert rc == 0
    assert _snapshot_tree(ws) == before_snap
    assert not (ws / "ctf_client.log").exists()

    out = buf.getvalue()
    assert "CtfShitCli Local TUI (Read-Only Prototype)" in out
    assert "Challenge #1 — Alpha SQLi" in out
    assert "Beta RSA" in out
    assert "Challenge #2 — Beta RSA" in out
    assert "Local Environment Diagnostics" in out
    assert "Offline Command & Keyboard Reference" in out
    assert "CtfShitCli Yerel TUI (Salt Okunur Prototip)" in out
    assert "Genel Bakış" in out
    for secret_val in secrets.values():
        assert secret_val not in out


@pytest.mark.unit
def test_local_tui_non_tty_eof_ctrl_c_narrow_ascii_and_readonly_0o555(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-TTY returns 1, EOF returns 0, Ctrl-C returns 130, narrow/ASCII works, 0o555 succeeds."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    ws = tmp_path / "ws_tui_edge"
    _setup_tui_workspace(ws)

    buf = io.StringIO()
    con_narrow = Console(file=buf, force_terminal=False, legacy_windows=True, width=60, color_system=None)

    assert run_local_tui(ws, console=con_narrow, is_tty=False) == 1
    assert "Interactive Terminal Required" in buf.getvalue()

    buf.truncate(0)
    buf.seek(0)
    assert run_local_tui(ws, console=con_narrow, snapshot=True) == 0
    assert "CtfShitCli Local TUI" in buf.getvalue()
    assert "✔" not in buf.getvalue()

    assert run_local_tui(ws, console=con_narrow, input_fn=lambda _p: (_ for _ in ()).throw(EOFError()), is_tty=True) == 0

    def _raise_ki(*_args, **_kwargs):
        raise KeyboardInterrupt

    assert run_local_tui(ws, console=con_narrow, input_fn=_raise_ki, is_tty=True) == 130
    monkeypatch.setattr(local_tui, "load_local_tui_data", _raise_ki)
    assert run_local_tui(ws, console=con_narrow, input_fn=lambda _p: "q", is_tty=True) == 130
    monkeypatch.undo()

    # Ctrl-C after toggling language to Turkish renders Turkish interruption notice
    buf.truncate(0)
    buf.seek(0)
    toggle_then_ki = iter(["l"])

    def _toggle_ki(_p: str) -> str:
        try:
            return next(toggle_then_ki)
        except StopIteration:
            raise KeyboardInterrupt

    assert run_local_tui(ws, lang="en", console=con_narrow, input_fn=_toggle_ki, is_tty=True) == 130
    assert "kullanıcı tarafından iptal edildi" in buf.getvalue()

    # Turkish docs tab renders localized command & shortcut descriptions
    buf.truncate(0)
    buf.seek(0)
    assert run_local_tui(ws, lang="tr", initial_tab="docs", console=con_narrow, snapshot=True) == 0
    assert "Yerel ortam ve çalışma alanı tanılaması" in " ".join(buf.getvalue().replace("│", " ").split())

    if os.name == "posix":
        os.chmod(ws / "ctf_cache.db", 0o444)
        os.chmod(ws, 0o555)
        try:
            assert run_local_tui(ws, console=con_narrow, snapshot=True) == 0
        finally:
            os.chmod(ws, 0o755)
            os.chmod(ws / "ctf_cache.db", 0o644)


@pytest.mark.unit
def test_local_tui_cli_isolation_and_snapshot_subprocess(tmp_path: Path) -> None:
    """local_tui is not imported at CLI startup and runs standalone with --snapshot."""
    probe = (
        "import sys, ctfshitcli.cli; "
        "sys.exit('local_tui imported eagerly') if 'ctfshitcli.local_tui' in sys.modules else None"
    )
    p_iso = subprocess.run(
        [sys.executable, "-c", probe],
        env={"PYTHONPATH": REPO_SRC},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert p_iso.returncode == 0, p_iso.stderr + p_iso.stdout

    ws = tmp_path / "ws_snap"
    _setup_tui_workspace(ws)
    p_snap = subprocess.run(
        [
            sys.executable,
            "-m",
            "ctfshitcli.local_tui",
            "--workspace",
            str(ws),
            "--tab",
            "challenges",
            "--lang",
            "tr",
            "--width",
            "90",
            "--no-color",
            "--snapshot",
        ],
        env={"PYTHONPATH": REPO_SRC, "LC_ALL": "C.UTF-8"},
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert p_snap.returncode == 0, p_snap.stderr
    assert "CtfShitCli Yerel TUI" in p_snap.stdout
    assert "Alpha SQLi" in p_snap.stdout
    assert "\x1b" not in p_snap.stdout


@pytest.mark.unit
def test_local_tui_defers_stats_until_stats_tab_and_reuses_in_session(tmp_path: Path) -> None:
    """Overview and non-stats tabs never trigger stats collection; stats tab loads once per refresh."""
    from ctfshitcli.adapters import LocalWorkspaceAdapter

    ws = tmp_path / "ws_lazy"
    _setup_tui_workspace(ws)

    class _SpyAdapter(LocalWorkspaceAdapter):
        def __init__(self) -> None:
            self.get_stats_calls = 0

        def get_stats(self, *, cwd=None, env_path=None, profile=None):  # type: ignore[override]
            self.get_stats_calls += 1
            return super().get_stats(cwd=cwd, env_path=env_path, profile=profile)

    # 1. Non-stats snapshots & refresh on overview do not load stats
    for tab in ("overview", "challenges", "profiles", "diagnostics", "docs"):
        spy = _SpyAdapter()
        buf = io.StringIO()
        con = Console(file=buf, width=100, force_terminal=False, color_system=None)
        assert run_local_tui(ws, initial_tab=tab, snapshot=True, adapter=spy, console=con) == 0
        assert spy.get_stats_calls == 0

    # 2. Interactive: overview -> refresh -> docs -> stats (loads once) -> overview -> stats (reused) -> refresh (reloads) -> quit
    spy_int = _SpyAdapter()
    buf_int = io.StringIO()
    con_int = Console(file=buf_int, width=100, force_terminal=False, color_system=None)
    cmds = iter(["r", "5", "6", "1", "s", "r", "q"])
    rc = run_local_tui(
        ws,
        initial_tab="overview",
        adapter=spy_int,
        console=con_int,
        input_fn=lambda _p: next(cmds),
        is_tty=True,
    )
    assert rc == 0
    assert spy_int.get_stats_calls == 2
    assert "Local Statistics & Report Preview" in buf_int.getvalue()

    # 3. Direct --tab stats --snapshot loads stats once (EN/TR) & works on empty workspace
    for lang in ("en", "tr"):
        spy_snap = _SpyAdapter()
        buf_snap = io.StringIO()
        con_snap = Console(file=buf_snap, width=100, force_terminal=False, color_system=None)
        assert run_local_tui(ws, lang=lang, initial_tab="stats", snapshot=True, adapter=spy_snap, console=con_snap) == 0
        assert spy_snap.get_stats_calls == 1

    empty_ws = tmp_path / "empty_ws"
    empty_ws.mkdir()
    buf_empty = io.StringIO()
    con_empty = Console(file=buf_empty, width=100, force_terminal=False, color_system=None)
    assert run_local_tui(empty_ws, initial_tab="stats", snapshot=True, console=con_empty) == 0


@pytest.mark.parametrize("bad_query", ["x" * 300, "é" * 129])
def test_tui_search_invalid_attempts_enforces_limit(tmp_path: Path, bad_query: str) -> None:
    ws = tmp_path / "ws_search_limit"
    _setup_tui_workspace(ws)
    buf = io.StringIO()
    con = Console(file=buf, width=100, force_terminal=False, color_system=None)
    # Trigger search ('/') then feed oversized invalid search strings until limit=2
    inputs = iter(["/", bad_query, "/", bad_query])
    rc = run_local_tui(
        ws,
        initial_tab="challenges",
        console=con,
        limits=TUILimits(max_invalid_attempts=2, max_input_chars=200),
        input_fn=lambda _p: next(inputs),
        is_tty=True,
    )
    assert rc == 1
    output = buf.getvalue()
    assert "row detail takes priority" in output
    assert "profiles" in output
    assert "tui.too_many_invalid" not in output


def test_tui_discovers_workspace_root_from_challenge_subdir(tmp_path: Path) -> None:
    ws = tmp_path / "ws_subdir"
    _setup_tui_workspace(ws)
    subdir = ws / "web" / "alpha-sqli"
    assert subdir.is_dir()
    data = local_tui.load_local_tui_data(subdir)
    assert data.workspace_root == ws.resolve()
    assert len(data.challenges_result.challenges) >= 2


def test_tui_stats_snapshot_refuses_mismatched_selected_event(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    _setup_tui_workspace(workspace)
    env_file = tmp_path / "selected.env"
    env_file.write_text("CTF_URL=https://other.example.invalid\nCTF_TOKEN=ctfd_fixture_only\n", encoding="utf-8")
    buf = io.StringIO()
    console = Console(file=buf, width=100)

    assert run_local_tui(
        workspace, initial_tab="stats", snapshot=True, lang="tr", env_path=env_file, console=console,
    ) == 0
    assert "farklı bir etkinliğe ait" in buf.getvalue()
    assert "100.00%" not in buf.getvalue()


def test_tui_explicit_adapter_preserves_configuration_discovery_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.adapters import LocalWorkspaceAdapter
    from ctfshitcli.local_tui import _ensure_stats_loaded, load_local_tui_data

    workspace = tmp_path / "ws"
    _setup_tui_workspace(workspace)
    child = workspace / "nested"
    child.mkdir()
    (workspace / ".ctf_config.json").write_text("{}", encoding="utf-8")
    (workspace / ".env").unlink(missing_ok=True)
    (child / ".env").write_text("CTF_URL=https://other-event.example.org\n", encoding="utf-8")
    monkeypatch.delenv("CTF_URL", raising=False)
    adapter = LocalWorkspaceAdapter()
    eager = load_local_tui_data(child, adapter=adapter, include_stats=True)
    lazy = _ensure_stats_loaded(load_local_tui_data(child, adapter=adapter), adapter=adapter)
    for data in (eager, lazy):
        assert data.workspace_root == workspace
        assert data.challenges_result.cache_status == "identity_mismatch"
        assert data.stats_report is not None
        assert data.stats_report.cache_status == "identity_mismatch"
        assert not data.stats_report.cache_available
