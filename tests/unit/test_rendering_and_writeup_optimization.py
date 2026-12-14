"""Regression tests for Phase 5C table rendering parity, writeup dir_fd reuse, and pydantic-free config updates."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.console import Console
from rich.table import Table

from ctfshitcli import ui_renderer
from ctfshitcli.workspace_manager import add_challenge
from ctfshitcli.writeup_exporter import WriteupExportLimits, export_writeups_detailed


def _reference_flat_table(challenges: list, show_files: bool, target_console: Console) -> str:
    table = Table(
        title="[bold cyan]⚑ Available Challenges[/bold cyan]",
        border_style="bright_black",
        header_style="bold cyan",
        show_lines=False,
        expand=False,
    )
    table.add_column("#", style="dim cyan", width=5, justify="right")
    table.add_column("Name", style="bold white", width=28, no_wrap=True)
    table.add_column("Category", style="magenta", width=14)
    table.add_column("Pts", style="yellow", width=6, justify="right")
    table.add_column("Status", style="white", width=14)
    if show_files:
        table.add_column("Files", style="bright_black", width=6, justify="center")

    for ch in challenges:
        ch_id = ui_renderer._safe_markup_text(ch.get("id", "?"))
        name = ui_renderer._safe_markup_text(ch.get("name", "Unknown"))
        category = ui_renderer._safe_markup_text(ch.get("category") or "—")
        points = ui_renderer._safe_markup_text(ch.get("value", 0) if ch.get("value") is not None else 0)
        if ch.get("solved_by_me") is True:
            status = "[bold green]✔ Siz Çözdünüz[/bold green]"
        elif ch.get("solved_by_team") is True:
            status = "[bold blue]✔ Takım Çözdü[/bold blue]"
        else:
            status = "[red]○ Çözülmedi[/red]"
        if show_files:
            files_list = ch.get("files") or []
            table.add_row(ch_id, name, category, points, status, str(len(files_list)) if files_list else "—")
        else:
            table.add_row(ch_id, name, category, points, status)
    target_console.print(table)
    return target_console.file.getvalue()  # type: ignore[union-attr]


def _reference_grouped_table(challenges: list, target_console: Console) -> str:
    from collections import defaultdict

    from rich.panel import Panel

    groups: dict = defaultdict(list)
    for ch in challenges:
        groups[ch.get("category", "Uncategorized")].append(ch)
    colours = ["cyan", "magenta", "yellow", "green", "blue", "bright_cyan", "bright_magenta", "bright_yellow"]
    total = len(challenges)
    total_solved = sum(1 for c in challenges if c.get("solved_by_me") is True)
    total_team_solved = sum(
        1 for c in challenges if c.get("solved_by_me") is not True and c.get("solved_by_team") is True
    )
    team_part = f" · [bold blue]{total_team_solved}[/bold blue] team" if total_team_solved else ""
    target_console.print()
    target_console.print(
        Panel(
            f"[bold white]{total}[/bold white] challenges across "
            f"[bold cyan]{len(groups)}[/bold cyan] categories  ·  "
            f"[bold green]{total_solved}[/bold green] solved{team_part}  "
            f"[dim]({total - total_solved} remaining)[/dim]",
            title="[bold cyan]⚑  CTF Challenges[/bold cyan]",
            border_style="cyan",
            expand=False,
        )
    )
    target_console.print()
    for idx, (category, chs) in enumerate(sorted(groups.items())):
        colour = colours[idx % len(colours)]
        cat_solved = sum(1 for c in chs if c.get("solved_by_me") is True)
        cat_pts = sum((c.get("value") or 0) for c in chs)
        solved_pts = sum((c.get("value") or 0) for c in chs if c.get("solved_by_me") is True)
        cat_label = ui_renderer._safe_markup_text(str(category).upper())
        table = Table(
            title=(
                f"[bold {colour}]{cat_label}[/bold {colour}]  "
                f"[dim]{cat_solved}/{len(chs)} solved · "
                f"{solved_pts}/{cat_pts} pts[/dim]"
            ),
            border_style="bright_black",
            header_style=f"bold {colour}",
            show_lines=False,
            expand=False,
            min_width=60,
        )
        table.add_column("ID", style="dim", width=5, justify="right")
        table.add_column("Name", style="bold white", width=30, no_wrap=True)
        table.add_column("Pts", style="yellow", width=6, justify="right")
        table.add_column("Status", width=14)
        table.add_column("Files", style="bright_black", width=5, justify="center")
        for ch in sorted(chs, key=lambda x: x.get("value") or 0):
            fl = ch.get("files") or []
            st = (
                "[bold green]✔ Siz Çözdünüz[/bold green]"
                if ch.get("solved_by_me") is True
                else (
                    "[bold blue]✔ Takım Çözdü[/bold blue]"
                    if ch.get("solved_by_team") is True
                    else "[red]○ Çözülmedi[/red]"
                )
            )
            table.add_row(
                ui_renderer._safe_markup_text(ch.get("id", "?")),
                ui_renderer._safe_markup_text(ch.get("name", "Unknown")),
                ui_renderer._safe_markup_text(ch.get("value", 0) if ch.get("value") is not None else 0),
                st,
                str(len(fl)) if fl else "—",
            )
        target_console.print(table)
        target_console.print()
    return target_console.file.getvalue()  # type: ignore[union-attr]


@pytest.mark.unit
@pytest.mark.parametrize("width", [60, 80, 120])
@pytest.mark.parametrize("color_system", [None, "truecolor"])
def test_fast_challenge_tables_match_rich_byte_for_byte(
    monkeypatch: pytest.MonkeyPatch,
    width: int,
    color_system: str | None,
) -> None:
    """Fast Segment table renderers produce byte-identical output to rich.table.Table."""
    monkeypatch.setenv("COLUMNS", str(width))
    sample_rows = [
        {
            "id": 1,
            "name": "[bold red]Evil[/bold red]\x1b[31m\x1b]8;;https://x.invalid\x07link\x1b]8;;\x07",
            "category": "web",
            "value": 500,
            "solved_by_me": True,
            "solved_by_team": False,
            "files": ["a.zip"],
        },
        {
            "id": 2,
            "name": "VeryLongChallengeNameThatExceedsThirtyCharacters123456",
            "category": "crypto",
            "value": 0,
            "solved_by_me": False,
            "solved_by_team": True,
            "files": [],
        },
        {
            "id": 3,
            "name": "日本語チャレンジ🎉",
            "category": "pwn",
            "value": 100,
            "solved_by_me": False,
            "solved_by_team": False,
            "files": ["a", "b"],
        },
    ]
    edge_wrapping = sample_rows + [
        {
            "id": 4,
            "name": "Line1\nLine2",
            "category": "very-long-category-name-that-wraps",
            "value": 250,
            "solved_by_me": True,
            "solved_by_team": False,
            "files": [],
        }
    ]

    orig_console = ui_renderer.console
    try:
        for dataset in (sample_rows, edge_wrapping):
            for show_files in (True, False):
                ref_con = Console(
                    file=io.StringIO(),
                    width=width,
                    highlight=False,
                    color_system=color_system,  # type: ignore[arg-type]
                    force_terminal=(color_system is not None),
                )
                fast_buf = io.StringIO()
                ui_renderer.console = Console(
                    file=fast_buf,
                    width=width,
                    highlight=False,
                    color_system=color_system,  # type: ignore[arg-type]
                    force_terminal=(color_system is not None),
                )
                ref_out = _reference_flat_table(dataset, show_files, ref_con)
                ui_renderer.render_challenges_table(dataset, show_files=show_files)
                assert fast_buf.getvalue() == ref_out

            ref_grp = Console(
                file=io.StringIO(),
                width=width,
                highlight=False,
                color_system=color_system,  # type: ignore[arg-type]
                force_terminal=(color_system is not None),
            )
            fast_grp_buf = io.StringIO()
            ui_renderer.console = Console(
                file=fast_grp_buf,
                width=width,
                highlight=False,
                color_system=color_system,  # type: ignore[arg-type]
                force_terminal=(color_system is not None),
            )
            ref_grp_out = _reference_grouped_table(dataset, ref_grp)
            ui_renderer.render_challenges_by_category(dataset)
            assert fast_grp_buf.getvalue() == ref_grp_out
    finally:
        ui_renderer.console = orig_console


@pytest.mark.unit
def test_writeup_dir_fd_reuse_preserves_fallback_and_read_patch(temp_workspace: Path) -> None:
    """Writeup export works identically with supports_dir_fd=False and preserves _read_regular_utf8_from_fd patch."""
    c1 = add_challenge("web/alpha", challenge_id=1, workspace_root=temp_workspace)["root"]
    (c1 / "README.md").write_text("Alpha README", encoding="utf-8")
    (c1 / "notes.txt").write_text("Alpha notes", encoding="utf-8")
    meta = json.loads((c1 / ".challenge.json").read_text(encoding="utf-8"))
    meta["solved"] = True
    (c1 / ".challenge.json").write_text(json.dumps(meta), encoding="utf-8")

    out_fb = temp_workspace / "out_fallback.md"
    with patch("ctfshitcli.writeup_exporter.supports_dir_fd", return_value=False):
        res_fb = export_writeups_detailed(temp_workspace, out_fb, limits=WriteupExportLimits())
    assert res_fb.success is True
    assert res_fb.exported_count == 1
    assert "Alpha README" in out_fb.read_text(encoding="utf-8")
    assert "Alpha notes" in out_fb.read_text(encoding="utf-8")

    out_err = temp_workspace / "out_err.md"
    with patch("ctfshitcli.writeup_exporter._read_regular_utf8_from_fd", side_effect=OSError("EIO")):
        res_err = export_writeups_detailed(temp_workspace, out_err)
    assert res_err.success is True
    assert res_err.unreadable_sources == 2


@pytest.mark.unit
def test_update_workspace_config_avoids_pydantic_import(tmp_path: Path) -> None:
    """update_workspace_config validates and writes 0o600 JSON without importing pydantic."""
    ws = tmp_path / "ws"
    ws.mkdir()
    cfg_path = ws / ".ctf_config.json"
    cfg_path.write_text(json.dumps({"ctf_url": "https://ctf.example", "ctf_token": "tok", "api_timeout": 15}), encoding="utf-8")
    os.chmod(cfg_path, 0o600)

    repo_src = str(Path(__file__).resolve().parents[2] / "src")
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([repo_src, existing_pp]) if existing_pp else repo_src

    probe = (
        "import json, pathlib, sys; "
        "from ctfshitcli.workspace_manager import update_workspace_config; "
        f"k, v = update_workspace_config('timeout', '25', workspace_root=pathlib.Path({str(ws)!r})); "
        "assert k == 'api_timeout' and v == 25; "
        "assert 'pydantic' not in sys.modules, 'pydantic imported!'"
    )
    proc = subprocess.run([sys.executable, "-c", probe], env=env, capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr
    assert (cfg_path.stat().st_mode & 0o777) == 0o600


@pytest.mark.unit
def test_fast_table_falls_back_for_ascii_only_and_legacy_windows() -> None:
    """_FastChallengeTable delegates to rich.table.Table for legacy_windows and ascii_only consoles."""
    dataset = [
        {
            "id": 1,
            "name": "Alpha",
            "category": "web",
            "value": 100,
            "solved_by_me": True,
            "solved_by_team": False,
            "files": ["a.zip"],
        },
        {
            "id": 2,
            "name": "Beta",
            "category": "crypto",
            "value": 200,
            "solved_by_me": False,
            "solved_by_team": False,
            "files": [],
        },
    ]
    orig_console = ui_renderer.console
    try:
        # 1. legacy_windows=True (triggers options.legacy_windows and ASCII/legacy box substitution)
        ref_legacy = Console(
            file=io.StringIO(),
            width=100,
            highlight=False,
            legacy_windows=True,
            force_terminal=False,
            safe_box=True,
        )
        fast_legacy_buf = io.StringIO()
        ui_renderer.console = Console(
            file=fast_legacy_buf,
            width=100,
            highlight=False,
            legacy_windows=True,
            force_terminal=False,
            safe_box=True,
        )
        ref_legacy_out = _reference_flat_table(dataset, True, ref_legacy)
        ui_renderer.render_challenges_table(dataset, show_files=True)
        assert fast_legacy_buf.getvalue() == ref_legacy_out
        assert "┏" not in fast_legacy_buf.getvalue()

        # 2. options.ascii_only=True via encoding="ascii"
        class _AsciiIO(io.StringIO):
            @property
            def encoding(self) -> str:  # type: ignore[override]
                return "ascii"

        ref_ascii_buf = _AsciiIO()
        ref_ascii = Console(
            file=ref_ascii_buf,
            width=100,
            highlight=False,
            force_terminal=False,
            safe_box=True,
        )
        fast_ascii_buf = _AsciiIO()
        ui_renderer.console = Console(
            file=fast_ascii_buf,
            width=100,
            highlight=False,
            force_terminal=False,
            safe_box=True,
        )
        assert ref_ascii.options.ascii_only is True
        assert ui_renderer.console.options.ascii_only is True

        ref_ascii_out = _reference_flat_table(dataset, True, ref_ascii)
        ui_renderer.render_challenges_table(dataset, show_files=True)
        assert fast_ascii_buf.getvalue() == ref_ascii_out
        assert "┏" not in fast_ascii_buf.getvalue()
        assert "+" in fast_ascii_buf.getvalue() or "-" in fast_ascii_buf.getvalue()
    finally:
        ui_renderer.console = orig_console
