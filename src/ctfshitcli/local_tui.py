"""Isolated read-only Rich local TUI prototype (`T7.1`).

Evaluates a lightweight multi-tab local terminal interface built purely on
existing dependencies (``rich`` + stdlib + ``LocalWorkspaceAdapter``) without
altering core CLI startup, adding mandatory dependencies, initiating network
calls, or mutating user-owned workspaces.

Run standalone::

    python -m ctfshitcli.local_tui --workspace /path/to/ws [--snapshot] [--lang en|tr]
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ctfshitcli.adapters import LocalWorkspaceAdapter, LocalWorkspaceReaderPort
from ctfshitcli.cli_context import resolve_offline_expected_origin
from ctfshitcli.i18n import DEFAULT_LANGUAGE, SUPPORTED_LANGUAGES, language_context, resolve_language, t
from ctfshitcli.models import (
    DoctorReport,
    OfflineChallengeListResult,
    ProfileListResult,
    WorkspaceStatsReport,
    WorkspaceStatusReport,
)
from ctfshitcli.security import redact_text, sanitize_url, strip_control_chars
from ctfshitcli.services.browser import (
    build_local_challenge_detail,
    compute_local_category_breakdown,
    is_interactive_terminal,
)
from ctfshitcli.services.challenges import filter_offline_challenges, validate_offline_search_query
from ctfshitcli.terminal_theme import THEME_TOKENS, glyphs_for_console
from ctfshitcli.ui_renderer import _safe_markup_text

VALID_TABS: Tuple[str, ...] = ("overview", "challenges", "profiles", "diagnostics", "docs", "stats")
_FILTER_CYCLE: Tuple[Optional[str], ...] = (None, "unsolved", "solved")


@dataclass(frozen=True)
class TUILimits:
    """Finite resource and interaction safety limits for the local TUI prototype."""

    page_size: int = 12
    max_browsable_records: int = 5_000
    max_input_chars: int = 128
    max_invalid_attempts: int = 50
    max_session_turns: int = 500

    def __post_init__(self) -> None:
        for name in (
            "page_size",
            "max_browsable_records",
            "max_input_chars",
            "max_invalid_attempts",
            "max_session_turns",
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")


@dataclass
class TUIState:
    """Mutable ephemeral UI state for a single local TUI session (never persisted)."""

    tab: str = "overview"
    page: int = 0
    search_query: Optional[str] = None
    solved_filter: Optional[str] = None
    selected_challenge_idx: Optional[int] = None
    lang: str = DEFAULT_LANGUAGE


@dataclass(frozen=True)
class LocalTUISnapshotData:
    """Aggregated read-only local data rendered by the TUI."""

    workspace_root: Path
    status_report: WorkspaceStatusReport
    challenges_result: OfflineChallengeListResult
    doctor_report: DoctorReport
    profiles_result: ProfileListResult
    stats_report: Optional[WorkspaceStatsReport] = None


def _load_stats_report(
    status_rep: WorkspaceStatusReport,
    challenges_res: OfflineChallengeListResult,
    *,
    adapter: Optional[LocalWorkspaceReaderPort] = None,
    env_path: Optional[Path] = None,
) -> WorkspaceStatsReport:
    if adapter is not None:
        return adapter.get_stats(cwd=status_rep.cwd, env_path=env_path)
    from ctfshitcli.services.stats import collect_workspace_stats

    return collect_workspace_stats(
        cwd=status_rep.cwd,
        env_path=env_path,
        preloaded_status=status_rep,
        preloaded_offline=challenges_res,
    )


def _ensure_stats_loaded(
    data: LocalTUISnapshotData,
    *,
    adapter: Optional[LocalWorkspaceReaderPort] = None,
    env_path: Optional[Path] = None,
) -> LocalTUISnapshotData:
    if data.stats_report is not None:
        return data
    stats_rep = _load_stats_report(
        data.status_report,
        data.challenges_result,
        adapter=adapter,
        env_path=env_path,
    )
    return replace(data, stats_report=stats_rep)


def load_local_tui_data(
    workspace_root: Path,
    *,
    adapter: Optional[LocalWorkspaceReaderPort] = None,
    env_path: Optional[Path] = None,
    include_stats: bool = False,
) -> LocalTUISnapshotData:
    """Load read-only workspace status, cached challenges, diagnostics, and profiles."""
    ws_resolved = Path(workspace_root).resolve()
    reader: LocalWorkspaceReaderPort = adapter or LocalWorkspaceAdapter()
    status_rep = reader.get_status(cwd=ws_resolved, env_path=env_path)
    effective_ws = status_rep.workspace_root or ws_resolved

    expected_origin: Optional[str] = status_rep.event_origin
    if expected_origin is None:
        try:
            expected_origin = resolve_offline_expected_origin({"env": env_path}, effective_ws, cwd=ws_resolved)
        except (FileNotFoundError, ValueError, OSError):
            expected_origin = None

    challenges_res = reader.list_offline_challenges(
        workspace_root=effective_ws,
        expected_origin=expected_origin,
    )
    doctor_rep = reader.run_diagnostics(cwd=ws_resolved, env_path=env_path)
    profiles_rep = reader.list_profiles()
    stats_rep: Optional[WorkspaceStatsReport] = (
        _load_stats_report(
            status_rep,
            challenges_res,
            adapter=adapter,
            env_path=env_path,
        )
        if include_stats
        else None
    )
    return LocalTUISnapshotData(
        workspace_root=effective_ws,
        status_report=status_rep,
        challenges_result=challenges_res,
        doctor_report=doctor_rep,
        profiles_result=profiles_rep,
        stats_report=stats_rep,
    )


def _visible_challenges(
    data: LocalTUISnapshotData,
    state: TUIState,
    limits: TUILimits,
) -> List[Dict[str, Any]]:
    raw = list(data.challenges_result.challenges)[: limits.max_browsable_records]
    return filter_offline_challenges(
        raw,
        search=state.search_query,
        solved_filter=state.solved_filter,
    )


def _render_header(console: Console, state: TUIState, data: LocalTUISnapshotData) -> None:
    glyphs = glyphs_for_console(console)
    brand = THEME_TOKENS["brand"]
    accent = THEME_TOKENS["accent_secondary"]
    heading = THEME_TOKENS["heading"]
    tab_label = t(f"tui.tab.{state.tab}") if state.tab in VALID_TABS else t("tui.tab.challenges")
    ws_disp = _safe_markup_text(redact_text(str(data.workspace_root)))
    nav_key = "tui.challenges.nav_bar" if state.tab == "challenges" else "tui.nav_bar"
    console.print(
        Panel(
            f"[{brand}]{glyphs.flag} {t('tui.app_title')}[/{brand}]  "
            f"[{accent}][{tab_label}][/{accent}]  [dim]({state.lang.upper()})[/dim]\n"
            f"[dim]{ws_disp}[/dim]\n"
            f"[{heading}]{_safe_markup_text(t(nav_key))}[/{heading}]",
            border_style=str(THEME_TOKENS["border"]),
            expand=True,
            padding=(0, 1),
        )
    )


def _render_overview_tab(console: Console, data: LocalTUISnapshotData) -> None:
    glyphs = glyphs_for_console(console)
    rep = data.status_report
    narrow = console.width < 72
    event_disp = _safe_markup_text(redact_text(rep.event_name or t("status.val.not_set")))
    origin_disp = _safe_markup_text(sanitize_url(rep.event_origin) if rep.event_origin else t("status.val.not_set"))

    local_counts = t(
        "tui.overview.counts_fmt",
        solved=rep.local_challenges_solved,
        total=rep.local_challenges_total,
        points=0,
    )
    c_total = rep.cache_challenges_total or 0
    c_solved = rep.cache_challenges_solved or 0
    c_pts = rep.cache_total_points or 0
    c_earned = rep.cache_earned_points or 0
    pct = int((c_solved * 100) / c_total) if c_total > 0 else 0

    lines = [
        f"[bold]{t('tui.overview.event')}:[/bold] {event_disp}",
        f"[bold]{t('tui.overview.origin')}:[/bold] {origin_disp}",
        f"[bold]{t('tui.overview.local_counts')}:[/bold] {rep.local_challenges_solved}/{rep.local_challenges_total}",
        f"[bold]{t('tui.overview.cache_counts')}:[/bold] "
        + t("tui.overview.counts_fmt", solved=c_solved, total=c_total, points=c_pts),
        f"[bold]{t('tui.overview.progress')}:[/bold] "
        + t("tui.overview.progress_fmt", pct=pct, earned=c_earned, total=c_pts),
    ]
    if not rep.local_challenges_available:
        lines[2] = f"[bold]{t('tui.overview.local_counts')}:[/bold] {local_counts}"
    console.print(
        Panel(
            "\n".join(lines),
            title=f"[{THEME_TOKENS['heading']}]{t('tui.tab.overview')}[/{THEME_TOKENS['heading']}]",
            border_style=str(THEME_TOKENS["border_subtle"]),
            expand=True,
        )
    )

    cat_rows = compute_local_category_breakdown(data.challenges_result.challenges)
    if cat_rows:
        tbl = Table(
            title=f"[{THEME_TOKENS['heading']}]{t('tui.overview.categories')}[/{THEME_TOKENS['heading']}]",
            border_style=str(THEME_TOKENS["border_subtle"]),
            header_style=str(THEME_TOKENS["table_header"]),
            expand=narrow,
        )
        tbl.add_column(t("browse.categories.col.category"), style=str(THEME_TOKENS["accent_secondary"]))
        tbl.add_column(t("browse.categories.col.total"), justify="right")
        tbl.add_column(t("browse.categories.col.solved"), style=str(THEME_TOKENS["success"]), justify="right")
        tbl.add_column(t("browse.categories.col.remaining"), style=str(THEME_TOKENS["error"]), justify="right")
        tbl.add_column(t("browse.categories.col.points"), style=str(THEME_TOKENS["points"]), justify="right")
        for row in cat_rows:
            tbl.add_row(
                _safe_markup_text(redact_text(row.category)),
                str(row.total),
                str(row.solved),
                str(row.remaining),
                str(row.points),
            )
        console.print(tbl)
    elif data.challenges_result.error:
        console.print(f"[{THEME_TOKENS['warning']}]{glyphs.warning} {_safe_markup_text(redact_text(data.challenges_result.error))}[/{THEME_TOKENS['warning']}]")


def _render_challenges_tab(
    console: Console,
    data: LocalTUISnapshotData,
    state: TUIState,
    limits: TUILimits,
) -> List[Dict[str, Any]]:
    glyphs = glyphs_for_console(console)
    filtered = _visible_challenges(data, state, limits)
    total_pages = max(1, (len(filtered) + limits.page_size - 1) // limits.page_size)
    if state.page >= total_pages:
        state.page = total_pages - 1
    start = state.page * limits.page_size
    page_items = filtered[start : start + limits.page_size]

    state_key = f"tui.challenges.filter_{state.solved_filter or 'all'}"
    search_disp = _safe_markup_text(redact_text(state.search_query)) if state.search_query else t("tui.challenges.search_none")
    console.print(
        "[dim]"
        + t(
            "tui.challenges.filter_bar",
            state=t(state_key),
            search=search_disp,
            page=state.page + 1,
            total_pages=total_pages,
            total=len(filtered),
        )
        + "[/dim]"
    )

    if not page_items:
        console.print(f"[{THEME_TOKENS['info']}]{t('table.empty_title')}: {t('table.empty_detail')}[/{THEME_TOKENS['info']}]")
        console.print(t("tui.challenges.controls", max_idx=1), style="dim", markup=False)
        return page_items

    name_width = max(14, min(32, console.width - 52))
    tbl = Table(
        border_style=str(THEME_TOKENS["border_subtle"]),
        header_style=str(THEME_TOKENS["table_header"]),
        expand=False,
    )
    tbl.add_column(t("browse.col.index"), style=str(THEME_TOKENS["points"]), width=4, justify="right")
    tbl.add_column(t("browse.col.id"), style=str(THEME_TOKENS["muted"]), width=5, justify="right")
    tbl.add_column(t("browse.col.name"), style=str(THEME_TOKENS["primary"]), width=name_width, no_wrap=True)
    tbl.add_column(t("browse.col.category"), style=str(THEME_TOKENS["accent_secondary"]), width=12)
    tbl.add_column(t("browse.col.points"), style=str(THEME_TOKENS["points"]), width=6, justify="right")
    tbl.add_column(t("browse.col.status"), width=13)

    for idx, ch in enumerate(page_items, start=1):
        if ch.get("solved_by_me") is True:
            st_txt = f"[{THEME_TOKENS['success']}]{glyphs.solved} {t('table.status.solved_by_me')}[/{THEME_TOKENS['success']}]"
        elif ch.get("solved_by_team") is True:
            st_txt = f"[{THEME_TOKENS['team']}]{glyphs.team_solved} {t('table.status.solved_by_team')}[/{THEME_TOKENS['team']}]"
        else:
            st_txt = f"[{THEME_TOKENS['error']}]{glyphs.unsolved} {t('table.status.unsolved')}[/{THEME_TOKENS['error']}]"
        tbl.add_row(
            str(idx),
            _safe_markup_text(ch.get("id", "?")),
            _safe_markup_text(redact_text(str(ch.get("name") or "Unknown"))),
            _safe_markup_text(redact_text(str(ch.get("category") or glyphs.dash))),
            _safe_markup_text(ch.get("value", 0) or 0),
            st_txt,
        )

    console.print(tbl)
    console.print(t("tui.challenges.controls", max_idx=len(page_items)), style="dim", markup=False)
    return page_items


def _render_detail_subview(
    console: Console,
    ch: Dict[str, Any],
    data: LocalTUISnapshotData,
) -> None:
    glyphs = glyphs_for_console(console)
    detail = build_local_challenge_detail(
        ch,
        workspace_root=data.workspace_root,
        result=data.challenges_result,
    )
    if detail.local_dir_status == "id_mismatch" and detail.local_dir_relpath and detail.local_dir_conflict_id is not None:
        local_disp = t(
            "browse.detail.local_id_mismatch",
            relpath=_safe_markup_text(redact_text(detail.local_dir_relpath)),
            other_id=detail.local_dir_conflict_id,
        )
    elif detail.local_dir_status == "unverified" and detail.local_dir_relpath:
        local_disp = t(
            "browse.detail.local_unverified",
            relpath=_safe_markup_text(redact_text(detail.local_dir_relpath)),
        )
    elif detail.local_dir_exists and detail.local_dir_relpath:
        local_disp = t("browse.detail.local_present", relpath=_safe_markup_text(redact_text(detail.local_dir_relpath)))
    else:
        local_disp = t("browse.detail.local_missing")

    title = t("browse.detail.title", id=detail.challenge_id, name=_safe_markup_text(redact_text(detail.name)))
    lines = [
        f"[bold]{t('browse.detail.category')}[/bold] {_safe_markup_text(redact_text(detail.category or glyphs.dash))}",
        f"[bold]{t('browse.detail.points')}[/bold] {detail.points}",
        f"[bold]{t('browse.detail.files')}[/bold] {detail.file_count}",
        f"[bold]{t('browse.detail.local_dir')}[/bold] {local_disp}",
        f"[bold]{t('browse.detail.cache_origin')}[/bold] {_safe_markup_text(detail.cache_origin_label)}",
        f"[bold]{t('browse.detail.cache_synced')}[/bold] {_safe_markup_text(detail.cache_synced_at or t('browse.val.unknown'))}",
        f"[dim]{t('browse.detail.readonly_note')}[/dim]",
    ]
    console.print(
        Panel(
            "\n".join(lines),
            title=f"[{THEME_TOKENS['heading']}]{title}[/{THEME_TOKENS['heading']}]",
            border_style=str(THEME_TOKENS["border"]),
            expand=True,
        )
    )
    console.print(t("browse.controls_subview"), style="dim", markup=False)


def _render_profiles_tab(console: Console, data: LocalTUISnapshotData) -> None:
    glyphs = glyphs_for_console(console)
    prof = data.profiles_result
    if not prof.profiles:
        console.print(f"[dim]{t('tui.profiles.empty')}[/dim]")
        return

    tbl = Table(
        title=f"[{THEME_TOKENS['heading']}]{t('tui.profiles.title')}[/{THEME_TOKENS['heading']}]",
        border_style=str(THEME_TOKENS["border_subtle"]),
        header_style=str(THEME_TOKENS["table_header"]),
        expand=False,
    )
    tbl.add_column(t("tui.profiles.col.name"), style=str(THEME_TOKENS["accent_secondary"]))
    tbl.add_column(t("tui.profiles.col.active"), justify="center")
    tbl.add_column(t("tui.profiles.col.workspace"))
    tbl.add_column(t("tui.profiles.col.status"))
    tbl.add_column(t("tui.profiles.col.flat"), justify="center")
    for item in prof.profiles:
        is_active = glyphs.solved if item.is_active else glyphs.dash
        flat_disp = t("browse.val.yes") if item.entry.default_flat else t("browse.val.no")
        status_disp = t("status.val.valid") if item.workspace_exists else t("status.val.plain_unavailable")
        tbl.add_row(
            _safe_markup_text(redact_text(item.entry.name)),
            is_active,
            _safe_markup_text(redact_text(str(item.entry.workspace_path))),
            status_disp,
            flat_disp,
        )
    console.print(tbl)


def _render_diagnostics_tab(console: Console, data: LocalTUISnapshotData) -> None:
    rep = data.doctor_report
    tbl = Table(
        title=f"[{THEME_TOKENS['heading']}]{t('tui.diagnostics.title')}[/{THEME_TOKENS['heading']}]",
        border_style=str(THEME_TOKENS["border_subtle"]),
        header_style=str(THEME_TOKENS["table_header"]),
        expand=False,
    )
    tbl.add_column(t("doctor.col.check"), style=str(THEME_TOKENS["accent_secondary"]))
    tbl.add_column(t("doctor.col.status"))
    tbl.add_column(t("doctor.col.finding"))
    for chk in rep.checks:
        sev = chk.severity.value
        style = {
            "PASS": THEME_TOKENS["success"],
            "WARNING": THEME_TOKENS["warning"],
            "FAIL": THEME_TOKENS["error"],
        }.get(sev, THEME_TOKENS["muted"])
        tbl.add_row(
            _safe_markup_text(chk.id),
            f"[{style}]{t(f'doctor.sev.{sev}')}[/{style}]",
            _safe_markup_text(redact_text(chk.summary)),
        )
    console.print(tbl)


def _render_stats_tab(console: Console, data: LocalTUISnapshotData, lang: str) -> None:
    stats = data.stats_report
    if stats is None:
        console.print(
            Panel(
                t("stats.val.unavailable"),
                title=f"[{THEME_TOKENS['heading']}]{t('tui.stats.title')}[/{THEME_TOKENS['heading']}]",
                border_style=str(THEME_TOKENS["border_subtle"]),
                expand=True,
            )
        )
        return

    if stats.errors and stats.data_source == "unavailable":
        from ctfshitcli.services.stats import localize_stats_error

        console.print(
            Panel(
                "\n".join(_safe_markup_text(redact_text(localize_stats_error(error))) for error in stats.errors),
                title=t("stats.error_title"),
                border_style=str(THEME_TOKENS["error"]),
            )
        )
        return

    from ctfshitcli.services.dayi_interop import DAYI_INTEROP_CONTRACT
    from ctfshitcli.services.reporting import generate_local_report

    preview_md = generate_local_report(stats, fmt="markdown", language=lang)
    preview_lines = preview_md.splitlines()[:18]
    compat_line = (
        f"{DAYI_INTEROP_CONTRACT['partner_project']} "
        f"({DAYI_INTEROP_CONTRACT['format']}, schema v{DAYI_INTEROP_CONTRACT['supported_schema_versions'][0]}, "
        f"read-only={not DAYI_INTEROP_CONTRACT['auto_launch_supported']})"
    )
    body = "\n".join(_safe_markup_text(line) for line in preview_lines)
    body += f"\n\n[bold]{_safe_markup_text(t('tui.stats.dayi_title'))}:[/bold] {_safe_markup_text(compat_line)}"
    console.print(
        Panel(
            body,
            title=f"[{THEME_TOKENS['heading']}]{t('tui.stats.title')}[/{THEME_TOKENS['heading']}]",
            border_style=str(THEME_TOKENS["border_subtle"]),
            expand=True,
        )
    )


def _render_docs_tab(console: Console) -> None:
    lines = [
        f"[bold]{t('tui.docs.commands_heading')}:[/bold]",
        f"  ctf doctor [--json]               {t('tui.docs.cmd.doctor')}",
        f"  ctf status [--json] [--profile]   {t('tui.docs.cmd.status')}",
        f"  ctf list --offline [--search]     {t('tui.docs.cmd.list')}",
        f"  ctf list --offline --interactive  {t('tui.docs.cmd.interactive')}",
        f"  ctf profile {{list,show,add,use}}   {t('tui.docs.cmd.profile')}",
        f"  ctf stats [--json] [--profile]    {t('tui.docs.cmd.stats')}",
        f"  ctf report [--format markdown]    {t('tui.docs.cmd.report')}",
        f"  ctf export/import workspace       {t('tui.docs.cmd.portability')}",
        f"  DayiStegoSolver report-v1.json    {t('tui.docs.cmd.dayi')}",
        "",
        f"[bold]{t('tui.docs.keys_heading')}:[/bold]",
        f"  {_safe_markup_text(t('tui.docs.keys_tabs'))}",
        f"  {_safe_markup_text(t('tui.docs.keys_actions'))}",
    ]
    console.print(
        Panel(
            "\n".join(lines),
            title=f"[{THEME_TOKENS['heading']}]{t('tui.docs.title')}[/{THEME_TOKENS['heading']}]",
            border_style=str(THEME_TOKENS["border_subtle"]),
            expand=True,
        )
    )


def render_tui_frame(
    console: Console,
    data: LocalTUISnapshotData,
    state: TUIState,
    limits: TUILimits,
) -> List[Dict[str, Any]]:
    """Render one complete frame of the local TUI prototype and return current page items."""
    page_items: List[Dict[str, Any]] = []
    with language_context(state.lang):
        _render_header(console, state, data)
        if state.selected_challenge_idx is not None:
            filtered = _visible_challenges(data, state, limits)
            if 0 <= state.selected_challenge_idx < len(filtered):
                _render_detail_subview(console, filtered[state.selected_challenge_idx], data)
            else:
                state.selected_challenge_idx = None
                page_items = _render_challenges_tab(console, data, state, limits)
        elif state.tab == "overview":
            _render_overview_tab(console, data)
        elif state.tab == "challenges":
            page_items = _render_challenges_tab(console, data, state, limits)
        elif state.tab == "profiles":
            _render_profiles_tab(console, data)
        elif state.tab == "diagnostics":
            _render_diagnostics_tab(console, data)
        elif state.tab == "stats":
            _render_stats_tab(console, data, state.lang)
        else:
            _render_docs_tab(console)
        console.print(f"[dim]{t('tui.readonly_footer')}[/dim]")
    return page_items


def _validate_tui_input(raw: str, max_chars: int) -> Optional[str]:
    stripped = raw.rstrip("\r\n")
    if len(stripped) > max_chars:
        return None
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in stripped):
        return None
    return stripped.strip()


def run_local_tui(
    workspace_root: Path,
    *,
    lang: Optional[str] = None,
    initial_tab: str = "overview",
    snapshot: bool = False,
    limits: Optional[TUILimits] = None,
    adapter: Optional[LocalWorkspaceReaderPort] = None,
    console: Optional[Console] = None,
    input_fn: Optional[Callable[[str], str]] = None,
    is_tty: Optional[bool] = None,
    env_path: Optional[Path] = None,
) -> int:
    """Run the isolated read-only local TUI prototype (interactive or single-frame snapshot)."""
    active_console = console or Console()
    effective_lang = resolve_language(lang)
    tab_norm = initial_tab if initial_tab in VALID_TABS else "overview"
    state: Optional[TUIState] = None

    try:
        active_limits = limits or TUILimits()
        if not snapshot:
            tty_ok = is_interactive_terminal() if is_tty is None else bool(is_tty)
            if not tty_ok:
                with language_context(effective_lang):
                    active_console.print(
                        f"[{THEME_TOKENS['error']}]{t('tui.non_tty_title')}: {t('tui.non_tty_detail')}[/{THEME_TOKENS['error']}]"
                    )
                return 1

        data = load_local_tui_data(
            workspace_root,
            adapter=adapter,
            env_path=env_path,
            include_stats=(tab_norm == "stats"),
        )
        state = TUIState(tab=tab_norm, lang=effective_lang)

        if snapshot:
            if state.tab == "stats":
                data = _ensure_stats_loaded(data, adapter=adapter, env_path=env_path)
            render_tui_frame(active_console, data, state, active_limits)
            return 0

        read_input = input_fn if input_fn is not None else input
        invalid_attempts = 0
        turns = 0

        while turns < active_limits.max_session_turns:
            turns += 1
            if state.tab == "stats":
                data = _ensure_stats_loaded(data, adapter=adapter, env_path=env_path)
            page_items = render_tui_frame(active_console, data, state, active_limits)
            try:
                with language_context(state.lang):
                    raw_cmd = read_input(f"{t('tui.prompt')}: ")
            except EOFError:
                with language_context(state.lang):
                    active_console.print(f"[{THEME_TOKENS['info']}]{t('tui.eof')}[/{THEME_TOKENS['info']}]")
                return 0

            cleaned = _validate_tui_input(raw_cmd, active_limits.max_input_chars)
            if cleaned is None:
                invalid_attempts += 1
                with language_context(state.lang):
                    active_console.print(f"[{THEME_TOKENS['warning']}]{t('browse.invalid_control')}[/{THEME_TOKENS['warning']}]")
                if invalid_attempts >= active_limits.max_invalid_attempts:
                    with language_context(state.lang):
                        active_console.print(f"[{THEME_TOKENS['warning']}]{t('tui.limit_title')}: {t('tui.limit_detail')}[/{THEME_TOKENS['warning']}]")
                    return 1
                continue

            cmd = cleaned.lower()
            if cmd in ("q", "quit"):
                with language_context(state.lang):
                    active_console.print(f"[{THEME_TOKENS['info']}]{t('tui.closed')}[/{THEME_TOKENS['info']}]")
                return 0

            if state.selected_challenge_idx is not None:
                if cmd in ("", "b", "back"):
                    state.selected_challenge_idx = None
                    invalid_attempts = 0
                    continue
                invalid_attempts += 1
                safe_choice = _safe_markup_text(strip_control_chars(redact_text(cleaned)))
                with language_context(state.lang):
                    active_console.print(
                        f"[{THEME_TOKENS['warning']}]{t('browse.invalid_subview', choice=safe_choice)}[/{THEME_TOKENS['warning']}]"
                    )
                if invalid_attempts >= active_limits.max_invalid_attempts:
                    with language_context(state.lang):
                        active_console.print(
                            f"[{THEME_TOKENS['warning']}]{t('tui.limit_title')}: {t('tui.limit_detail')}[/{THEME_TOKENS['warning']}]"
                        )
                    return 1
                continue

            # Global navigation & actions
            if cmd in ("1", "o", "overview") and (state.tab != "challenges" or cmd in ("o", "overview")):
                state.tab = "overview"
                invalid_attempts = 0
                continue
            if cmd in ("2", "c", "challenges") and (state.tab != "challenges" or cmd in ("c", "challenges")):
                state.tab = "challenges"
                invalid_attempts = 0
                continue
            if cmd in ("3", "profiles") and (state.tab != "challenges" or cmd == "profiles"):
                state.tab = "profiles"
                invalid_attempts = 0
                continue
            if cmd in ("4", "d", "diagnostics") and (state.tab != "challenges" or cmd in ("d", "diagnostics")):
                state.tab = "diagnostics"
                invalid_attempts = 0
                continue
            if cmd in ("5", "?", "docs") and (state.tab != "challenges" or cmd in ("?", "docs")):
                state.tab = "docs"
                invalid_attempts = 0
                continue
            if cmd in ("6", "s", "stats") and (state.tab != "challenges" or cmd in ("s", "stats")):
                state.tab = "stats"
                invalid_attempts = 0
                continue
            if cmd == "l":
                state.lang = "tr" if state.lang == "en" else "en"
                invalid_attempts = 0
                continue
            if cmd == "r":
                data = load_local_tui_data(
                    workspace_root,
                    adapter=adapter,
                    env_path=env_path,
                    include_stats=(state.tab == "stats"),
                )
                invalid_attempts = 0
                continue

            if state.tab == "challenges":
                if cmd == "/":
                    try:
                        with language_context(state.lang):
                            raw_q = read_input(f"{t('tui.challenges.search_prompt')}: ")
                    except EOFError:
                        with language_context(state.lang):
                            active_console.print(f"[{THEME_TOKENS['info']}]{t('tui.eof')}[/{THEME_TOKENS['info']}]")
                        return 0
                    cleaned_q = _validate_tui_input(raw_q, active_limits.max_input_chars)
                    try:
                        if cleaned_q is None:
                            raise ValueError("Rejected terminal input")
                        state.search_query = validate_offline_search_query(cleaned_q) if cleaned_q else None
                    except ValueError:
                        invalid_attempts += 1
                        with language_context(state.lang):
                            active_console.print(
                                f"[{THEME_TOKENS['warning']}]{t('tui.challenges.invalid_search', error=t('tui.challenges.input_rejected'))}[/{THEME_TOKENS['warning']}]"
                            )
                            if invalid_attempts >= active_limits.max_invalid_attempts:
                                active_console.print(
                                    f"[{THEME_TOKENS['warning']}]{t('tui.limit_title')}: {t('tui.limit_detail')}[/{THEME_TOKENS['warning']}]"
                                )
                                return 1
                        continue
                    state.page = 0
                    invalid_attempts = 0
                    continue
                if cmd == "f":
                    cur_idx = _FILTER_CYCLE.index(state.solved_filter)
                    state.solved_filter = _FILTER_CYCLE[(cur_idx + 1) % len(_FILTER_CYCLE)]
                    state.page = 0
                    invalid_attempts = 0
                    continue
                if cmd in ("n", "next"):
                    state.page += 1
                    invalid_attempts = 0
                    continue
                if cmd in ("p", "prev"):
                    if state.page > 0:
                        state.page -= 1
                    else:
                        state.tab = "profiles"
                    invalid_attempts = 0
                    continue
                if cleaned.isascii() and cleaned.isdigit():
                    choice_num = int(cleaned)
                    if 1 <= choice_num <= len(page_items):
                        state.selected_challenge_idx = (state.page * active_limits.page_size) + (choice_num - 1)
                        invalid_attempts = 0
                        continue
            elif cmd == "p":
                state.tab = "profiles"
                invalid_attempts = 0
                continue

            # A numeric shortcut switches tabs only when it did not match a challenge row.
            if cleaned in ("1", "2", "3", "4", "5", "6"):
                state.tab = VALID_TABS[int(cleaned) - 1]
                invalid_attempts = 0
                continue

            invalid_attempts += 1
            safe_choice = _safe_markup_text(strip_control_chars(redact_text(cleaned)))
            with language_context(state.lang):
                active_console.print(f"[{THEME_TOKENS['warning']}]{t('tui.invalid_cmd', choice=safe_choice)}[/{THEME_TOKENS['warning']}]")
            if invalid_attempts >= active_limits.max_invalid_attempts:
                with language_context(state.lang):
                    active_console.print(f"[{THEME_TOKENS['warning']}]{t('tui.limit_title')}: {t('tui.limit_detail')}[/{THEME_TOKENS['warning']}]")
                return 1
    except KeyboardInterrupt:
        ki_lang = state.lang if state is not None else effective_lang
        with language_context(ki_lang):
            active_console.print()
            active_console.print(f"[{THEME_TOKENS['warning']}]{t('tui.interrupted')}[/{THEME_TOKENS['warning']}]")
        return 130

    turn_lang = state.lang if state is not None else effective_lang
    with language_context(turn_lang):
        active_console.print(
            f"[{THEME_TOKENS['warning']}]{t('tui.limit_title')}: {t('tui.limit_detail')}[/{THEME_TOKENS['warning']}]"
        )
    return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Standalone CLI entrypoint for the isolated read-only local TUI prototype."""
    parser = argparse.ArgumentParser(
        prog="python -m ctfshitcli.local_tui",
        description="Isolated read-only Rich local TUI prototype (T7.1 evaluation).",
    )
    parser.add_argument("--workspace", type=Path, default=Path.cwd(), help="Workspace directory (default: cwd).")
    parser.add_argument("--lang", choices=SUPPORTED_LANGUAGES, default=None, help="Display language (en or tr).")
    parser.add_argument("--tab", choices=VALID_TABS, default="overview", help="Initial tab.")
    parser.add_argument("--snapshot", action="store_true", help="Render a single non-interactive frame and exit.")
    parser.add_argument("--width", type=int, default=None, help="Override console width (e.g. 60 or 120).")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color styling.")
    args = parser.parse_args(argv)

    con = Console(
        width=args.width,
        no_color=True if args.no_color else None,
        color_system=None if args.no_color else "auto",
    )
    return run_local_tui(
        args.workspace,
        lang=args.lang,
        initial_tab=args.tab,
        snapshot=args.snapshot,
        console=con,
    )


if __name__ == "__main__":
    raise SystemExit(main())
