"""
UI Renderer Module
Terminal output formatting and rendering using the rich library.
Provides beautiful, dark-theme-friendly tables, alerts, panels, and progress indicators.

v2.0 Additions:
  - render_challenges_by_category() — category-grouped challenge tree table
  - render_config_panel()           — rich config display (replaces plain print)
  - render_workspace_init()         — workspace init success panel
  - render_challenge_added()        — challenge scaffolding success panel
  - render_download_summary()       — file download result panel
"""

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlsplit

from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.text import Text

from ctfshitcli.i18n import t
from ctfshitcli.security import REDACTED_PLACEHOLDER, redact_text, redact_value, sanitize_url, strip_control_chars
from ctfshitcli.terminal_theme import THEME_TOKENS, category_palette, create_console, glyphs_for_console

# ─── Global Console ───────────────────────────────────────────────────────────
console = create_console()


def _safe_markup_text(value: object, *, preserve_newlines: bool = False) -> str:
    """Strip terminal control characters and escape Rich markup tags in untrusted text."""
    return escape(strip_control_chars(str(value), preserve_whitespace=preserve_newlines))


# ─── Challenges ───────────────────────────────────────────────────────────────


def _fast_plain_text(value: object) -> str:
    """Convert an untrusted cell value to safe plain text without Rich markup parsing."""
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return strip_control_chars(str(value))


def _fit_cell_text(text: str, width: int, justify: str, no_wrap: bool) -> Optional[str]:
    """Fit single-line text to `width` using Rich cell width rules, or return None if wrapping needed."""
    from rich.cells import cell_len, set_cell_size

    clen = cell_len(text)
    if clen > width:
        if not no_wrap:
            return None
        if width <= 1:
            return "…"[:width]
        return set_cell_size(text, width - 1) + "…"
    pad = width - clen
    if pad == 0:
        return text
    if justify == "right":
        return (" " * pad) + text
    if justify == "center":
        left = pad // 2
        return (" " * left) + text + (" " * (pad - left))
    return text + (" " * pad)


class _FastChallengeTable:
    """Direct Rich Segment renderable for fixed-width challenge tables with exact Table fallback."""

    def __init__(
        self,
        title_markup: str,
        columns: Sequence[Tuple[str, str, int, str, bool]],
        rows: Sequence[Tuple[Tuple[str, Optional[str]], ...]],
        *,
        border_style: Optional[str] = None,
        header_style: Optional[str] = None,
        min_width: Optional[int] = None,
    ) -> None:
        self.title_markup = title_markup
        self.columns = tuple(columns)
        self.rows = rows
        self.border_style = border_style if border_style is not None else str(THEME_TOKENS["border_subtle"])
        self.header_style = header_style if header_style is not None else str(THEME_TOKENS["table_header"])
        self.min_width = min_width

    def _build_fallback_table(self) -> Any:
        from rich.table import Table

        table = Table(
            title=self.title_markup,
            border_style=self.border_style,
            header_style=self.header_style,
            show_lines=False,
            expand=False,
            min_width=self.min_width,
        )
        for hdr, style, width, justify, no_wrap in self.columns:
            table.add_column(hdr, style=style, width=width, justify=justify, no_wrap=no_wrap)  # type: ignore[arg-type]
        for row in self.rows:
            cells: List[str] = []
            for text, override in row:
                escaped = escape(text)
                if override is not None:
                    cells.append(f"[{override}]{escaped}[/{override}]")
                else:
                    cells.append(escaped)
            table.add_row(*cells)
        return table

    def __rich_console__(self, target_console: Console, options: Any):
        from rich.cells import cell_len
        from rich.segment import Segment

        widths = [c[2] for c in self.columns]
        total_width = sum(w + 2 for w in widths) + len(widths) + 1
        if (
            not self.rows
            or options.max_width < total_width
            or options.ascii_only
            or options.legacy_windows
            or (self.min_width is not None and total_width < self.min_width)
        ):
            yield from target_console.render(self._build_fallback_table(), options)
            return

        col_meta = [(c[2], c[3], c[4]) for c in self.columns]
        formatted_rows: List[List[Tuple[str, int, int, Optional[str]]]] = []
        for row in self.rows:
            frow: List[Tuple[str, int, int, Optional[str]]] = []
            for (raw_text, override), (col_w, justify, no_wrap) in zip(row, col_meta):
                if "\n" in raw_text or "\r" in raw_text:
                    yield from target_console.render(self._build_fallback_table(), options)
                    return
                if override is not None and justify == "left":
                    clen = cell_len(raw_text)
                    if clen > col_w:
                        yield from target_console.render(self._build_fallback_table(), options)
                        return
                    frow.append((raw_text, 0, col_w - clen, override))
                else:
                    fitted = _fit_cell_text(raw_text, col_w, justify, no_wrap)
                    if fitted is None:
                        yield from target_console.render(self._build_fallback_table(), options)
                        return
                    frow.append((fitted, 0, 0, override))
            formatted_rows.append(frow)

        nl = Segment.line()
        bstyle = target_console.get_style(self.border_style)
        title_text = target_console.render_str(self.title_markup, style="table.title", justify="center")
        title_opts = options.update_width(total_width)
        for line in target_console.render_lines(title_text, title_opts, pad=True):
            yield from line
            yield nl

        yield Segment("┏" + "┳".join("━" * (w + 2) for w in widths) + "┓", bstyle)
        yield nl

        hstyle = target_console.get_style("table.header") + target_console.get_style(self.header_style)
        bar_heavy = Segment("┃", bstyle)
        sp_h = Segment(" ", hstyle)
        yield bar_heavy
        for hdr, _style, col_w, justify, _no_wrap in self.columns:
            fitted_hdr = _fit_cell_text(hdr, col_w, justify, True)
            if fitted_hdr is None:
                fitted_hdr = hdr[:col_w]
            yield sp_h
            yield Segment(fitted_hdr, hstyle)
            yield sp_h
            yield bar_heavy
        yield nl

        yield Segment("┡" + "╇".join("━" * (w + 2) for w in widths) + "┩", bstyle)
        yield nl

        base_cell = target_console.get_style("table.cell")
        col_styles = [base_cell + target_console.get_style(c[1]) for c in self.columns]
        sp_cols = [Segment(" ", st) for st in col_styles]
        override_cache: Dict[Tuple[int, str], Any] = {}
        bar = Segment("│", bstyle)

        for frow in formatted_rows:
            yield bar
            for idx, (text_seg, _pad_l, pad_r, override) in enumerate(frow):
                cstyle = col_styles[idx]
                sp_c = sp_cols[idx]
                yield sp_c
                if override is not None:
                    key = (idx, override)
                    ostyle = override_cache.get(key)
                    if ostyle is None:
                        ostyle = cstyle + target_console.get_style(override)
                        override_cache[key] = ostyle
                    yield Segment(text_seg, ostyle)
                    if pad_r:
                        yield Segment(" " * pad_r, cstyle)
                else:
                    yield Segment(text_seg, cstyle)
                yield sp_c
                yield bar
            yield nl

        yield Segment("└" + "┴".join("─" * (w + 2) for w in widths) + "┘", bstyle)
        yield nl


def render_challenges_table(
    challenges: List[Dict[str, Any]],
    show_files: bool = True,
) -> None:
    """
    Render challenges as a flat formatted table.

    Args:
        challenges: List of challenge dicts from CTFd API.
        show_files: Whether to show file count column.
    """
    glyphs = glyphs_for_console(console)
    columns: List[Tuple[str, str, int, str, bool]] = [
        (t("table.col.id_hash"), str(THEME_TOKENS["muted"]), 5, "right", False),
        (t("table.col.name"), str(THEME_TOKENS["primary"]), 28, "left", True),
        (t("table.col.category"), str(THEME_TOKENS["accent_secondary"]), 14, "left", False),
        (t("table.col.points"), str(THEME_TOKENS["points"]), 6, "right", False),
        (t("table.col.status"), "", 15, "left", False),
    ]
    if show_files:
        columns.append((t("table.col.files"), str(THEME_TOKENS["muted"]), 6, "center", False))

    rows: List[Tuple[Tuple[str, Optional[str]], ...]] = []
    for ch in challenges:
        ch_id = _fast_plain_text(ch.get("id", "?"))
        name = _fast_plain_text(ch.get("name", "Unknown"))
        category = _fast_plain_text(ch.get("category") or glyphs.dash)
        raw_val = ch.get("value", 0)
        points = _fast_plain_text(raw_val if raw_val is not None else 0)
        row_solved = ch.get("solved_by_me") is True
        row_team_solved = ch.get("solved_by_team") is True

        if row_solved:
            status_cell: Tuple[str, Optional[str]] = (
                f"{glyphs.solved} {t('table.status.solved_by_me')}",
                str(THEME_TOKENS["success"]),
            )
        elif row_team_solved:
            status_cell = (
                f"{glyphs.team_solved} {t('table.status.solved_by_team')}",
                str(THEME_TOKENS["team"]),
            )
        else:
            status_cell = (
                f"{glyphs.unsolved} {t('table.status.unsolved')}",
                str(THEME_TOKENS["error"]),
            )

        if show_files:
            files_list = ch.get("files") or []
            file_count = str(len(files_list)) if files_list else glyphs.dash
            rows.append(((ch_id, None), (name, None), (category, None), (points, None), status_cell, (file_count, None)))
        else:
            rows.append(((ch_id, None), (name, None), (category, None), (points, None), status_cell))

    heading_style = THEME_TOKENS["heading"]
    console.print(
        _FastChallengeTable(
            f"[{heading_style}]{glyphs.flag} {t('table.available_challenges')}[/{heading_style}]",
            columns,
            rows,
            border_style=str(THEME_TOKENS["border_subtle"]),
            header_style=str(THEME_TOKENS["table_header"]),
        )
    )


def render_challenges_by_category(
    challenges: List[Dict[str, Any]],
) -> None:
    """
    Render challenges grouped by category — one rich Table per category.

    Args:
        challenges: List of challenge dicts from CTFd API.
    """
    if not challenges:
        render_info(t("table.empty_title"), t("table.empty_detail"))
        return

    from collections import defaultdict

    glyphs = glyphs_for_console(console)
    groups: Dict[str, list] = defaultdict(list)
    total_solved = 0
    total_team_solved = 0
    for ch in challenges:
        cat = ch.get("category", "Uncategorized")
        groups[cat].append(ch)
        if ch.get("solved_by_me") is True:
            total_solved += 1
        elif ch.get("solved_by_team") is True:
            total_team_solved += 1

    colours = category_palette()
    total = len(challenges)
    team_style = THEME_TOKENS["team"]
    team_part = (
        t("table.summary_team_part", team_solved=f"[{team_style}]{total_team_solved}[/{team_style}]")
        if total_team_solved
        else ""
    )

    heading_style = THEME_TOKENS["heading"]
    accent2_style = THEME_TOKENS["subheading"]
    success_style = THEME_TOKENS["success"]
    primary_style = THEME_TOKENS["primary"]
    console.print()
    console.print(
        Panel(
            t(
                "table.summary_grouped",
                total=f"[{primary_style}]{total}[/{primary_style}]",
                categories=f"[{accent2_style}]{len(groups)}[/{accent2_style}]",
                solved=f"[{success_style}]{total_solved}[/{success_style}]",
                team_part=team_part,
                remaining=total - total_solved,
            ),
            title=f"[{heading_style}]{glyphs.flag}  {t('table.ctf_challenges')}[/{heading_style}]",
            border_style=str(THEME_TOKENS["border"]),
            expand=False,
        )
    )
    console.print()

    for idx, (category, chs) in enumerate(sorted(groups.items())):
        colour = colours[idx % len(colours)]
        cat_solved = 0
        cat_pts = 0
        solved_pts = 0
        rows: List[Tuple[Tuple[str, Optional[str]], ...]] = []

        for ch in sorted(chs, key=lambda x: x.get("value") or 0):
            raw_val = ch.get("value")
            pts_val = raw_val or 0
            cat_pts += pts_val
            row_solved = ch.get("solved_by_me") is True
            row_team_solved = ch.get("solved_by_team") is True
            if row_solved:
                cat_solved += 1
                solved_pts += pts_val
                status_cell: Tuple[str, Optional[str]] = (
                    f"{glyphs.solved} {t('table.status.solved_by_me')}",
                    str(THEME_TOKENS["success"]),
                )
            elif row_team_solved:
                status_cell = (
                    f"{glyphs.team_solved} {t('table.status.solved_by_team')}",
                    str(THEME_TOKENS["team"]),
                )
            else:
                status_cell = (
                    f"{glyphs.unsolved} {t('table.status.unsolved')}",
                    str(THEME_TOKENS["error"]),
                )

            files_list = ch.get("files") or []
            file_cnt = len(files_list)
            rows.append(
                (
                    (_fast_plain_text(ch.get("id", "?")), None),
                    (_fast_plain_text(ch.get("name", "Unknown")), None),
                    (_fast_plain_text(raw_val if raw_val is not None else 0), None),
                    status_cell,
                    (str(file_cnt) if file_cnt else glyphs.dash, None),
                )
            )

        cat_label = _safe_markup_text(str(category).upper())
        columns: Tuple[Tuple[str, str, int, str, bool], ...] = (
            (t("table.col.id"), str(THEME_TOKENS["muted"]), 5, "right", False),
            (t("table.col.name"), str(THEME_TOKENS["primary"]), 30, "left", True),
            (t("table.col.points"), str(THEME_TOKENS["points"]), 6, "right", False),
            (t("table.col.status"), "", 15, "left", False),
            (t("table.col.files"), str(THEME_TOKENS["muted"]), 5, "center", False),
        )
        cat_meta = t("table.category_header_meta", solved=cat_solved, total=len(chs), earned=solved_pts, points=cat_pts)
        console.print(
            _FastChallengeTable(
                f"[bold {colour}]{cat_label}[/bold {colour}]  [dim]{cat_meta}[/dim]",
                columns,
                rows,
                border_style=str(THEME_TOKENS["border_subtle"]),
                header_style=f"bold {colour}",
                min_width=60,
            )
        )
        console.print()


# ─── Flag Submission ──────────────────────────────────────────────────────────

def render_flag_result(
    challenge_id: int,
    challenge_name: str,
    success: bool,
    message: str,
    correct: Optional[bool] = None,
    status: Optional[str] = None,
) -> None:
    """
    Render flag submission result with a styled panel.

    Args:
        challenge_id:   Challenge ID.
        challenge_name: Challenge name.
        success:        Whether submission request succeeded.
        message:        Response message from CTFd.
        correct:        Whether flag was correct (None if unknown).
        status:         Normalized or raw status string.
    """
    norm_status = (status or "").strip().lower()
    if norm_status == "already_solved":
        icon, title, style = "★", "[yellow]Already Solved[/yellow]", "yellow"
    elif norm_status == "correct" or (success and correct is True and not norm_status):
        icon, title, style = "✔", "[bold green]Correct Flag![/bold green]", "green"
    elif norm_status == "paused":
        icon, title, style = "⏸", "[yellow]Competition Paused[/yellow]", "yellow"
    elif norm_status in ("ratelimited", "rate_limited"):
        icon, title, style = "⏳", "[yellow]Rate Limited[/yellow]", "yellow"
    elif norm_status == "unknown" or (correct is None and norm_status not in ("incorrect", "error")):
        icon, title, style = "?", "[yellow]Outcome Unknown[/yellow]", "yellow"
    elif norm_status == "incorrect" or (success and correct is False):
        icon, title, style = "✗", "[bold red]Wrong Flag[/bold red]", "red"
    else:
        icon, title, style = "⚠", "[yellow]Submission Error[/yellow]", "yellow"

    safe_name = _safe_markup_text(challenge_name)
    safe_message = _safe_markup_text(message, preserve_newlines=True)
    content = (
        f"[bold]Challenge:[/bold] [cyan]#{challenge_id}[/cyan] — {safe_name}\n"
        f"[bold]Result:[/bold]    {safe_message}"
    )
    if status:
        content += f"\n[bold]Status:[/bold]    [dim]{_safe_markup_text(status)}[/dim]"

    console.print(
        Panel(
            content,
            title=f"{icon}  {title}",
            style=style,
            expand=False,
            padding=(1, 2),
        )
    )


# ─── Generic Alerts ───────────────────────────────────────────────────────────

def render_error(message: str, details: Optional[str] = None) -> None:
    """Render an error panel."""
    glyphs = glyphs_for_console(console)
    primary_style = THEME_TOKENS["primary"]
    err_style = THEME_TOKENS["error"]
    content = f"[{primary_style}]{_safe_markup_text(redact_text(message))}[/{primary_style}]"
    if details:
        content += f"\n[dim]{_safe_markup_text(redact_text(details), preserve_newlines=True)}[/dim]"
    console.print(
        Panel(content, title=f"[{err_style}]{escape(glyphs.error)}  {t('alert.error')}[/{err_style}]", style="red",
              expand=False, padding=(0, 2))
    )


def render_success(message: str, details: Optional[str] = None) -> None:
    """Render a success panel."""
    glyphs = glyphs_for_console(console)
    primary_style = THEME_TOKENS["primary"]
    ok_style = THEME_TOKENS["success"]
    content = f"[{primary_style}]{_safe_markup_text(message)}[/{primary_style}]"
    if details:
        content += f"\n[dim]{_safe_markup_text(details, preserve_newlines=True)}[/dim]"
    console.print(
        Panel(content, title=f"[{ok_style}]{escape(glyphs.success)}  {t('alert.success')}[/{ok_style}]", style="green",
              expand=False, padding=(0, 2))
    )


def render_info(message: str, details: Optional[str] = None) -> None:
    """Render an info panel."""
    glyphs = glyphs_for_console(console)
    primary_style = THEME_TOKENS["primary"]
    info_style = THEME_TOKENS["info"]
    content = f"[{primary_style}]{_safe_markup_text(message)}[/{primary_style}]"
    if details:
        content += f"\n[dim]{_safe_markup_text(details, preserve_newlines=True)}[/dim]"
    console.print(
        Panel(
            content,
            title=f"[{info_style}]{escape(glyphs.info)}  {t('alert.info')}[/{info_style}]",
            border_style=str(THEME_TOKENS["accent_secondary"]),
            expand=False,
            padding=(0, 2),
        )
    )


def render_warning(message: str, details: Optional[str] = None) -> None:
    """Render a warning panel."""
    glyphs = glyphs_for_console(console)
    primary_style = THEME_TOKENS["primary"]
    warn_style = THEME_TOKENS["warning"]
    content = f"[{primary_style}]{_safe_markup_text(redact_text(message))}[/{primary_style}]"
    if details:
        content += f"\n[dim]{_safe_markup_text(redact_text(details), preserve_newlines=True)}[/dim]"
    console.print(
        Panel(content, title=f"[{warn_style}]{escape(glyphs.warning)}  {t('alert.warning')}[/{warn_style}]", style="yellow",
              expand=False, padding=(0, 2))
    )


def render_alert(
    title: str,
    message: str,
    alert_type: str = "info",
) -> None:
    """
    Render a generic alert panel (backward-compatible).

    Args:
        title:      Alert title.
        message:    Alert message content.
        alert_type: One of: info, warning, error, success.
    """
    handlers = {
        "info":    render_info,
        "success": render_success,
        "warning": render_warning,
        "error":   render_error,
    }
    handler = handlers.get(alert_type, render_info)
    handler(title, message)


# ─── Scoreboard ───────────────────────────────────────────────────────────────

def render_scoreboard_table(
    scoreboard: List[Dict[str, Any]],
    limit: Optional[int] = None,
) -> None:
    """Render scoreboard as a formatted table."""
    from rich.table import Table

    table = Table(
        title="[bold cyan]🏆 Scoreboard[/bold cyan]",
        border_style="bright_black",
        header_style="bold cyan",
        show_lines=False,
        expand=False,
    )
    table.add_column("Rank",       style="dim yellow",  width=6,  justify="right")
    table.add_column("Team",       style="bold white",  width=28, no_wrap=True)
    table.add_column("Score",      style="yellow",      width=10, justify="right")
    table.add_column("Challenges", style="magenta",     width=12, justify="center")

    data = scoreboard[:limit] if limit else scoreboard

    MEDAL = {1: "🥇", 2: "🥈", 3: "🥉"}
    for idx, team in enumerate(data, start=1):
        rank_str      = MEDAL.get(idx, str(idx))
        name          = _safe_markup_text(team.get("name", "Unknown"))
        score         = _safe_markup_text(team.get("score", 0))
        challenge_cnt = str(len(team.get("solves", [])))
        table.add_row(rank_str, name, score, challenge_cnt)

    console.print(table)


# ─── Bulk Submission ──────────────────────────────────────────────────────────

def render_bulk_submission_summary(
    total: int,
    successful: int,
    failed: int,
    skipped: int,
    *,
    already_solved: int = 0,
    paused: int = 0,
    ratelimited: int = 0,
    errors: int = 0,
    ambiguous: int = 0,
    invalid_rows: int = 0,
    submitted: Optional[int] = None,
) -> None:
    """Render summary of bulk flag submissions."""
    attempted = submitted if submitted is not None else max(0, total - skipped)
    success_rate = (successful / attempted * 100) if attempted > 0 else 0.0

    lines = [
        f"[bold]Total Records:[/bold]  {total} (Submitted: {attempted})",
        f"[bold green]✔ Correct:[/bold green]       {successful}",
        f"[bold red]✗ Incorrect:[/bold red]     {failed}",
    ]
    if already_solved:
        lines.append(f"[bold yellow]★ Already Solved:[/bold yellow] {already_solved}")
    if paused:
        lines.append(f"[yellow]⏸ Paused:[/yellow]         {paused}")
    if ratelimited:
        lines.append(f"[yellow]⏳ Rate Limited:[/yellow]   {ratelimited}")
    if errors:
        lines.append(f"[red]⚠ Errors:[/red]         {errors}")
    if ambiguous:
        lines.append(f"[yellow]? Ambiguous:[/yellow]      {ambiguous}")
    if skipped:
        lines.append(f"[bold yellow]⊘ Unprocessed:[/bold yellow]    {skipped}")
    if invalid_rows:
        lines.append(f"[dim]Invalid CSV rows skipped: {invalid_rows}[/dim]")
    lines.append(f"[bold]Success Rate:[/bold]   {success_rate:.1f}%")

    console.print(
        Panel(
            "\n".join(lines),
            title="[bold cyan]Bulk Submission Summary[/bold cyan]",
            style="cyan",
            expand=False,
            padding=(1, 2),
        )
    )


# ─── Workspace ────────────────────────────────────────────────────────────────

def _format_safe_url_markup(url: str) -> str:
    """Format a URL for Rich output without exposing credentials in text or OSC 8 hyperlinks."""
    raw = str(url).strip()
    safe = sanitize_url(raw)
    has_control = any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in safe)
    if (
        safe == raw
        and safe.startswith(("http://", "https://"))
        and "[" not in safe
        and "]" not in safe
        and "\\" not in safe
        and REDACTED_PLACEHOLDER not in safe
        and not has_control
        and not any(ch.isspace() for ch in safe)
    ):
        try:
            parsed = urlsplit(safe)
            if parsed.netloc and "@" not in parsed.netloc and parsed.hostname:
                _ = parsed.port
                return f"[link={safe}]{escape(safe)}[/link]"
        except ValueError:
            pass
    return escape(strip_control_chars(safe))


def render_workspace_init(
    workspace_path: Path,
    ctf_name: str,
    ctf_url: str,
) -> None:
    """
    Render workspace initialization success panel with a directory tree.

    Args:
        workspace_path: Path to the workspace root.
        ctf_name:       CTF event name.
        ctf_url:        CTFd platform URL.
    """
    from rich.tree import Tree

    tree = Tree(
        f"[bold cyan]{_safe_markup_text(workspace_path.name)}/[/bold cyan]",
        guide_style="bright_black",
    )
    tree.add("[green].ctf_config.json[/green]  [dim]← workspace config[/dim]")
    tree.add("[yellow]flags.csv[/yellow]         [dim]← flag log[/dim]")
    tree.add("[blue]notes/[/blue]            [dim]← free-form notes[/dim]")
    ch = tree.add("[bright_black]<category>/[/bright_black]")
    ch.add("[bright_black]<challenge>/[/bright_black]")

    header = Text.from_markup(
        f"[bold]CTF:[/bold]      [cyan]{_safe_markup_text(ctf_name)}[/cyan]\n"
        f"[bold]Platform:[/bold] {_format_safe_url_markup(ctf_url)}\n"
        f"[bold]Path:[/bold]     {_safe_markup_text(workspace_path)}\n"
    )

    console.print(
        Panel(
            Group(header, tree),
            title="[bold green]✔  Workspace Initialized[/bold green]",
            style="green",
            expand=False,
            padding=(1, 2),
        )
    )


def render_challenge_added(
    challenge_dir: Path,
    created_files: dict,
) -> None:
    """
    Render challenge scaffolding success panel.

    Args:
        challenge_dir: Path to the created challenge directory.
        created_files: Dict mapping file type → Path.
    """
    from rich.tree import Tree

    tree = Tree(
        f"[bold cyan]{_safe_markup_text(challenge_dir.parent.name)}/[/bold cyan]",
        guide_style="bright_black",
    )
    branch = tree.add(f"[bold magenta]{_safe_markup_text(challenge_dir.name)}/[/bold magenta]")

    labels = {
        "readme":    ("[green]README.md[/green]",   "challenge notes template"),
        "challenge_txt": ("[green]challenge.txt[/green]", "challenge description"),
        "notes_txt": ("[yellow]notes.txt[/yellow]", "recon notes template"),
        "meta":      ("[dim].challenge.json[/dim]", "metadata"),
    }
    for key, (styled, desc) in labels.items():
        if key in created_files:
            branch.add(f"{styled}  [dim]← {desc}[/dim]")

    console.print(
        Panel(
            tree,
            title="[bold green]✔  Challenge Directory Created[/bold green]",
            style="green",
            expand=False,
            padding=(1, 2),
        )
    )
    console.print(
        f"  [dim]cd[/dim] [bold]{_safe_markup_text(challenge_dir)}[/bold]"
    )


# ─── Config Display ───────────────────────────────────────────────────────────

def render_config_panel(config) -> None:
    """
    Display current configuration in a styled panel (token masked).

    Args:
        config: ConfigManager instance.
    """
    token = config.api_token
    token_display = redact_value(token, empty_placeholder="—")

    content = (
        f"[bold]CTF Name:[/bold]      [cyan]{_safe_markup_text(config.ctf_name) or '—'}[/cyan]\n"
        f"[bold]Platform URL:[/bold]  {_format_safe_url_markup(config.ctf_url)}\n"
        f"[bold]API Token:[/bold]     [dim]{_safe_markup_text(token_display)}[/dim]\n"
        f"[bold]Poll Interval:[/bold] {_safe_markup_text(config.poll_interval)}s\n"
        f"[bold]API Timeout:[/bold]   {_safe_markup_text(config.api_timeout)}s\n"
        f"[bold]Max Retries:[/bold]   {_safe_markup_text(config.max_retries)}\n"
        f"[bold]Log Level:[/bold]     {_safe_markup_text(config.log_level)}"
    )
    console.print(
        Panel(
            content,
            title="[bold cyan]⚙  Configuration[/bold cyan]",
            border_style="cyan",
            expand=False,
            padding=(1, 2),
        )
    )


# ─── Download Summary ─────────────────────────────────────────────────────────

def render_download_summary(
    downloaded: Sequence[Union[str, Path]],
    failed: Sequence[Union[str, Path]],
    dest_dir: Path,
) -> None:
    """Render summary of downloaded files."""
    lines = []
    if downloaded:
        lines.append(f"[bold green]✔ Downloaded {len(downloaded)} files[/bold green]")
        for f in downloaded:
            lines.append(f"  [dim]↳ {escape(strip_control_chars(str(f)))}[/dim]")
    if failed:
        lines.append(f"[bold red]✗ Failed to download {len(failed)} files[/bold red]")
        for f in failed:
            lines.append(f"  [dim]↳ {escape(strip_control_chars(str(f)))}[/dim]")

    content = "\n".join(lines) + f"\n\n[dim]→ {escape(strip_control_chars(str(dest_dir)))}[/dim]"
    style   = "green" if not failed else "yellow"
    title   = (
        "[bold green]✔  Download Complete[/bold green]"
        if not failed
        else "[bold yellow]⚠  Download Partial[/bold yellow]"
    )
    console.print(
        Panel(content, title=title, style=style, expand=False, padding=(1, 2))
    )

def render_hints_table(hints: List[Dict[str, Any]]) -> None:
    """Render hints table (ID, Cost, Status)."""
    if not hints:
        render_info("No hints available for this challenge.")
        return

    from rich.table import Table

    table = Table(
        title="[bold cyan]💡 Challenge Hints[/bold cyan]",
        border_style="bright_black",
        header_style="bold cyan",
        show_lines=False,
        expand=False,
    )
    table.add_column("ID", style="dim", width=5, justify="right")
    table.add_column("Cost", style="yellow", width=6, justify="right")
    table.add_column("Status", style="white", width=12)

    for hint in hints:
        h_id = _safe_markup_text(hint.get("id", "?"))
        cost = _safe_markup_text(hint.get("cost", 0))
        # Depending on CTFd data, it might have 'content' if unlocked or just a boolean
        unlocked = hint.get("content") is not None or hint.get("unlocked", False)
        status = "[bold green]Unlocked[/bold green]" if unlocked else "[dim]Locked[/dim]"
        table.add_row(h_id, cost, status)

    console.print(table)


def render_submission_history(
    attempts: List[Dict[str, Any]],
    challenge_id: Optional[int] = None,
    challenge_name: str = "",
) -> None:
    """Delegate submission history rendering to the authoritative history module."""
    from ctfshitcli.submission_history import render_submission_history as _render_history

    _render_history(attempts, challenge_id=challenge_id, challenge_name=challenge_name)



def _fmt_size(n: int) -> str:
    """Format byte count into human-readable string."""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# ─── Header / Misc ────────────────────────────────────────────────────────────

def print_header(text: str) -> None:
    """Print a restrained EMBER rule header."""
    from rich.rule import Rule

    heading_style = THEME_TOKENS["heading"]
    console.print()
    console.print(Rule(f"[{heading_style}]{_safe_markup_text(text)}[/{heading_style}]", style=str(THEME_TOKENS["accent"])))
    console.print()


def print_loading(message: str) -> None:
    """Print a simple loading indicator (no spinner — use rich.status for live)."""
    console.print(f"[dim cyan]⠋[/dim cyan] {_safe_markup_text(message)}", end="\r")


def clear_line() -> None:
    """Clear the current terminal line."""
    console.print(" " * 100, end="\r")


# ─── Diagnostics & Workspace Status (Phase 6A) ────────────────────────────────


def render_doctor_report(report: Any) -> None:
    """Render local diagnostic checks as a restrained Rich table and summary."""
    from rich.table import Table

    severity_styles = {
        "PASS": (t("doctor.sev.PASS"), str(THEME_TOKENS["success"])),
        "WARNING": (t("doctor.sev.WARNING"), str(THEME_TOKENS["warning"])),
        "FAIL": (t("doctor.sev.FAIL"), str(THEME_TOKENS["error"])),
        "NOT_APPLICABLE": (t("doctor.sev.NOT_APPLICABLE"), str(THEME_TOKENS["muted"])),
    }

    ws_display = (
        _safe_markup_text(redact_text(str(report.workspace_root)))
        if report.workspace_root
        else t("doctor.workspace_none")
    )
    heading_style = THEME_TOKENS["heading"]
    meta_txt = t(
        "doctor.header_meta",
        app_version=_safe_markup_text(report.app_version),
        python_version=_safe_markup_text(report.python_version),
        workspace=ws_display,
    )
    console.print(f"\n[{heading_style}]{t('doctor.title')}[/{heading_style}] [dim]{meta_txt}[/dim]")

    table = Table(
        border_style=str(THEME_TOKENS["border_subtle"]),
        header_style=str(THEME_TOKENS["table_header"]),
        show_lines=False,
        expand=False,
    )
    table.add_column(t("doctor.col.check"), style=str(THEME_TOKENS["primary"]), width=24)
    table.add_column(t("doctor.col.status"), width=10)
    table.add_column(t("doctor.col.finding"))

    for chk in report.checks:
        sev_val = chk.severity.value if hasattr(chk.severity, "value") else str(chk.severity)
        badge_text, style = severity_styles.get(sev_val, (sev_val, ""))
        finding = _safe_markup_text(redact_text(chk.summary))
        if chk.remediation:
            fix_line = t("doctor.fix_prefix", remediation=_safe_markup_text(redact_text(chk.remediation)))
            finding = f"{finding}\n[dim]{fix_line}[/dim]"
        badge_markup = f"[{style}]{badge_text}[/{style}]" if style else badge_text
        table.add_row(
            _safe_markup_text(chk.id),
            badge_markup,
            finding,
        )

    console.print(table)
    counts = report.counts
    summary_txt = t(
        "doctor.summary",
        pass_count=counts.get("pass", 0),
        warning_count=counts.get("warning", 0),
        fail_count=counts.get("fail", 0),
        na_count=counts.get("not_applicable", 0),
    )
    console.print(f"[dim]{summary_txt}[/dim]\n")


def render_status_report(report: Any) -> None:
    """Render local workspace and offline cache status in a restrained Rich layout."""
    from rich.table import Table

    if not report.workspace_found:
        for err in report.errors:
            render_error(t("status.title"), err)
        return

    event_disp = _safe_markup_text(redact_text(report.event_name or t("status.val.not_set")))
    origin_disp = (
        _safe_markup_text(sanitize_url(report.event_origin))
        if report.event_origin
        else t("status.val.unavailable")
    )
    ws_disp = _safe_markup_text(redact_text(str(report.workspace_root)))

    if report.config_valid:
        cfg_state = t("status.val.valid")
    elif report.config_valid is False:
        cfg_state = t("status.val.invalid")
    else:
        cfg_state = t("status.val.unknown")

    lines = [
        f"[bold]{t('status.label.workspace')}[/bold]      {ws_disp}",
        f"[bold]{t('status.label.event')}[/bold]          {event_disp} ({origin_disp})",
        f"[bold]{t('status.label.config')}[/bold]         {_safe_markup_text(report.config_source)} ({cfg_state})",
    ]
    if report.current_challenge_relpath:
        cid_txt = f"#{report.current_challenge_id} " if report.current_challenge_id else ""
        cname = report.current_challenge_name or ""
        lines.append(
            f"[bold]{t('status.label.current_dir')}[/bold]    "
            f"{_safe_markup_text(redact_text(report.current_challenge_relpath))} "
            f"({cid_txt}{_safe_markup_text(redact_text(cname))})"
        )

    if report.local_challenges_available and report.local_challenges_total is not None:
        local_line = t(
            "status.local_line",
            solved=report.local_challenges_solved,
            total=report.local_challenges_total,
            unsolved=report.local_challenges_unsolved,
        )
        if report.local_scan_truncated:
            local_line += t("status.local_partial")
        if report.local_metadata_errors:
            local_line += t("status.local_meta_errors", count=report.local_metadata_errors)
    else:
        local_line = t("status.val.plain_unavailable")
    lines.append(f"[bold]{t('status.label.local_metadata')}[/bold] {local_line}")

    if report.cache_available and report.cache_challenges_total is not None:
        freshness = t("status.val.stale") if report.cache_is_stale else t("status.val.fresh")
        prov = (
            t("status.val.legacy")
            if report.cache_is_legacy
            else (sanitize_url(report.cache_event_origin) if report.cache_event_origin else t("status.val.unverified"))
        )
        cache_line = t(
            "status.cache_line",
            solved=report.cache_challenges_solved,
            total=report.cache_challenges_total,
            earned=report.cache_earned_points,
            points=report.cache_total_points,
            freshness=freshness,
            origin=_safe_markup_text(prov),
        )
        if report.cache_last_sync_at:
            cache_line += t("status.cache_synced", timestamp=_safe_markup_text(report.cache_last_sync_at))
    else:
        cache_line = _safe_markup_text(report.cache_status)
    lines.append(f"[bold]{t('status.label.offline_cache')}[/bold]  {cache_line}")

    heading_style = THEME_TOKENS["heading"]
    console.print()
    console.print(
        Panel(
            "\n".join(lines),
            title=f"[{heading_style}]{t('status.title')}[/{heading_style}]",
            border_style=str(THEME_TOKENS["border"]),
            expand=False,
            padding=(1, 2),
        )
    )

    if report.local_categories:
        local_table = Table(
            title=f"[{THEME_TOKENS['subheading']}]{t('status.table.local_categories')}[/{THEME_TOKENS['subheading']}]",
            border_style=str(THEME_TOKENS["border_subtle"]),
            header_style=str(THEME_TOKENS["table_header"]),
            show_lines=False,
            expand=False,
        )
        local_table.add_column(t("status.col.category"), style=str(THEME_TOKENS["accent_secondary"]), width=20)
        local_table.add_column(t("status.col.total"), width=7, justify="right")
        local_table.add_column(t("status.col.solved"), style=str(THEME_TOKENS["success"]), width=7, justify="right")
        for row in report.local_categories:
            local_table.add_row(_safe_markup_text(redact_text(row.category)), str(row.total), str(row.solved))
        console.print(local_table)

    if report.cache_categories:
        cache_table = Table(
            title=f"[{THEME_TOKENS['subheading']}]{t('status.table.cached_categories')}[/{THEME_TOKENS['subheading']}]",
            border_style=str(THEME_TOKENS["border_subtle"]),
            header_style=str(THEME_TOKENS["table_header"]),
            show_lines=False,
            expand=False,
        )
        cache_table.add_column(t("status.col.category"), style=str(THEME_TOKENS["accent_secondary"]), width=20)
        cache_table.add_column(t("status.col.total"), width=7, justify="right")
        cache_table.add_column(t("status.col.solved"), style=str(THEME_TOKENS["success"]), width=7, justify="right")
        cache_table.add_column(t("status.col.points"), style=str(THEME_TOKENS["points"]), width=9, justify="right")
        for row in report.cache_categories:
            cache_table.add_row(
                _safe_markup_text(redact_text(row.category)),
                str(row.total),
                str(row.solved),
                str(row.points),
            )
        console.print(cache_table)

    for warn in report.warnings:
        render_warning(t("status.warning_title"), warn)
    for err in report.errors:
        render_error(t("status.error_title"), err)
    console.print()


def render_stats_report(report: Any) -> None:
    """Render a read-only ``WorkspaceStatsReport`` using Rich panels and tables."""
    from ctfshitcli.services.stats import localize_limitation, localize_stats_error

    lines: List[str] = []
    event_disp = _safe_markup_text(redact_text(report.event_name)) if report.event_name else t("stats.val.unavailable")
    lines.append(f"[bold]{t('stats.label.event')}[/bold]  {event_disp}")
    lines.append(f"[bold]{t('stats.label.source')}[/bold]  {_safe_markup_text(report.data_source)}")

    if report.total_challenges is not None and report.completed_challenges is not None:
        pct_str = f"{report.completion_pct:.2f}%" if report.completion_pct is not None else "-"
        comp_str = f"{report.completed_challenges}/{report.total_challenges} ({pct_str})"
    else:
        comp_str = t("stats.val.unavailable")
    lines.append(f"[bold]{t('stats.label.completion')}[/bold]  {comp_str}")

    if report.total_points is not None and report.earned_points is not None:
        pts_pct = f"{report.points_pct:.2f}%" if report.points_pct is not None else "-"
        pts_str = f"{report.earned_points}/{report.total_points} ({pts_pct})"
    else:
        pts_str = t("stats.val.unavailable")
    lines.append(f"[bold]{t('stats.label.points')}[/bold]  {pts_str}")

    if report.workspace_coverage_pct is not None and report.local_challenges_total is not None:
        cov_str = f"{report.local_challenges_total} ({report.workspace_coverage_pct:.2f}%)"
    elif report.local_challenges_total is not None:
        cov_str = str(report.local_challenges_total)
    else:
        cov_str = t("stats.val.unavailable")
    lines.append(f"[bold]{t('stats.label.coverage')}[/bold]  {cov_str}")

    if report.activity.available:
        act_str = f"{report.activity.accepted_attempts}/{report.activity.total_attempts}"
        if report.activity.last_activity_at:
            act_str += f" ({_safe_markup_text(report.activity.last_activity_at)})"
    else:
        act_str = t("stats.val.no_activity")
    lines.append(f"[bold]{t('stats.label.activity')}[/bold]  {act_str}")
    lines.append(f"[bold]{t('stats.label.attribution')}[/bold]  {t('stats.val.team_only')}")

    console.print()
    console.print(
        Panel(
            "\n".join(lines),
            title=f"[{THEME_TOKENS['heading']}]{t('stats.title')}[/{THEME_TOKENS['heading']}]",
            border_style=str(THEME_TOKENS["border"]),
            expand=False,
            padding=(1, 2),
        )
    )

    if report.categories:
        from rich.table import Table

        cat_table = Table(
            title=f"[{THEME_TOKENS['subheading']}]{t('stats.table.categories')}[/{THEME_TOKENS['subheading']}]",
            border_style=str(THEME_TOKENS["border_subtle"]),
            header_style=str(THEME_TOKENS["table_header"]),
            show_lines=False,
            expand=False,
        )
        cat_table.add_column(t("stats.col.category"), style=str(THEME_TOKENS["accent_secondary"]), width=20)
        cat_table.add_column(t("stats.col.completed"), style=str(THEME_TOKENS["success"]), width=10, justify="right")
        cat_table.add_column(t("stats.col.remaining"), width=7, justify="right")
        cat_table.add_column(t("stats.col.pct"), width=8, justify="right")
        cat_table.add_column(t("stats.col.points"), style=str(THEME_TOKENS["points"]), width=12, justify="right")
        cat_table.add_column(t("stats.col.local"), width=7, justify="right")
        for row in report.categories:
            done_str = f"{row.completed}/{row.total}" if row.total is not None and row.completed is not None else "-"
            rem_str = str(row.remaining) if row.remaining is not None else "-"
            pct_cell = f"{row.completion_pct:.2f}%" if row.completion_pct is not None else "-"
            pts_cell = (
                f"{row.earned_points}/{row.total_points}"
                if row.earned_points is not None and row.total_points is not None
                else "-"
            )
            local_cell = f"{row.local_dirs_solved}/{row.local_dirs_total}"
            cat_table.add_row(
                _safe_markup_text(redact_text(row.category)),
                done_str,
                rem_str,
                pct_cell,
                pts_cell,
                local_cell,
            )
        console.print(cat_table)

    if report.limitations:
        lim_lines = "\n".join(
            f"- {_safe_markup_text(redact_text(localize_limitation(item)))}"
            for item in report.limitations
        )
        console.print(
            Panel(
                lim_lines,
                title=f"[{THEME_TOKENS['muted']}]{t('stats.limitations_title')}[/{THEME_TOKENS['muted']}]",
                border_style=str(THEME_TOKENS["border_subtle"]),
                expand=False,
            )
        )

    for warn in report.warnings:
        render_warning(t("stats.warning_title"), warn)
    for err in report.errors:
        render_error(t("stats.error_title"), localize_stats_error(err))
    console.print()
