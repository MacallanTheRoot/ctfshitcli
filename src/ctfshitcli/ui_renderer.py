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
from typing import Any, Dict, List, Optional, Sequence, Union
from urllib.parse import urlsplit

from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.text import Text

from ctfshitcli.security import REDACTED_PLACEHOLDER, redact_value, sanitize_url, strip_control_chars

# ─── Global Console ───────────────────────────────────────────────────────────
# force_terminal=True ensures colours render in all environments
console = Console(highlight=False)


def _safe_markup_text(value: object, *, preserve_newlines: bool = False) -> str:
    """Strip terminal control characters and escape Rich markup tags in untrusted text."""
    return escape(strip_control_chars(str(value), preserve_whitespace=preserve_newlines))


# ─── Challenges ───────────────────────────────────────────────────────────────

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
    from rich.table import Table

    table = Table(
        title="[bold cyan]⚑ Available Challenges[/bold cyan]",
        border_style="bright_black",
        header_style="bold cyan",
        show_lines=False,
        expand=False,
    )

    table.add_column("#",         style="dim cyan",     width=5,  justify="right")
    table.add_column("Name",      style="bold white",   width=28, no_wrap=True)
    table.add_column("Category",  style="magenta",      width=14)
    table.add_column("Pts",       style="yellow",       width=6,  justify="right")
    table.add_column("Status",    style="white",        width=14)
    if show_files:
        table.add_column("Files", style="bright_black", width=6,  justify="center")

    for ch in challenges:
        ch_id = _safe_markup_text(ch.get("id", "?"))
        name = _safe_markup_text(ch.get("name", "Unknown"))
        category = _safe_markup_text(ch.get("category") or "—")
        points = _safe_markup_text(ch.get("value", 0) if ch.get("value") is not None else 0)
        row_solved = ch.get("solved_by_me") is True
        row_team_solved = ch.get("solved_by_team") is True

        if row_solved:
            status = "[bold green]✔ Siz Çözdünüz[/bold green]"
        elif row_team_solved:
            status = "[bold blue]✔ Takım Çözdü[/bold blue]"
        else:
            status = "[red]○ Çözülmedi[/red]"

        if show_files:
            files_list = ch.get("files") or []
            file_count = str(len(files_list)) if files_list else "—"
            table.add_row(ch_id, name, category, points, status, file_count)
        else:
            table.add_row(ch_id, name, category, points, status)

    console.print(table)


def render_challenges_by_category(
    challenges: List[Dict[str, Any]],
) -> None:
    """
    Render challenges grouped by category — one rich Table per category.

    Args:
        challenges: List of challenge dicts from CTFd API.
    """
    if not challenges:
        render_info("No challenges found", "The challenge list is empty.")
        return

    from collections import defaultdict

    from rich.table import Table

    groups: Dict[str, list] = defaultdict(list)
    for ch in challenges:
        cat = ch.get("category", "Uncategorized")
        groups[cat].append(ch)

    # Category colour palette (cycles)
    COLOURS = [
        "cyan", "magenta", "yellow", "green", "blue",
        "bright_cyan", "bright_magenta", "bright_yellow",
    ]

    total = len(challenges)
    total_solved = sum(1 for c in challenges if c.get("solved_by_me") is True)
    total_team_solved = sum(
        1 for c in challenges if c.get("solved_by_me") is not True and c.get("solved_by_team") is True
    )

    team_part = f" · [bold blue]{total_team_solved}[/bold blue] team" if total_team_solved else ""

    # Header
    console.print()
    console.print(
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
    console.print()

    for idx, (category, chs) in enumerate(sorted(groups.items())):
        colour = COLOURS[idx % len(COLOURS)]
        cat_solved = sum(1 for c in chs if c.get("solved_by_me") is True)
        cat_total = len(chs)
        cat_pts = sum((c.get("value") or 0) for c in chs)
        solved_pts = sum((c.get("value") or 0) for c in chs if c.get("solved_by_me") is True)

        cat_label    = _safe_markup_text(str(category).upper())
        table = Table(
            title=(
                f"[bold {colour}]{cat_label}[/bold {colour}]  "
                f"[dim]{cat_solved}/{cat_total} solved · "
                f"{solved_pts}/{cat_pts} pts[/dim]"
            ),
            border_style="bright_black",
            header_style=f"bold {colour}",
            show_lines=False,
            expand=False,
            min_width=60,
        )
        table.add_column("ID",     style="dim",          width=5,  justify="right")
        table.add_column("Name",   style="bold white",   width=30, no_wrap=True)
        table.add_column("Pts",    style="yellow",       width=6,  justify="right")
        table.add_column("Status", width=14)
        table.add_column("Files",  style="bright_black", width=5,  justify="center")

        for ch in sorted(chs, key=lambda x: x.get("value") or 0):
            row_solved = ch.get("solved_by_me") is True
            row_team_solved = ch.get("solved_by_team") is True
            files_list = ch.get("files") or []
            file_cnt = len(files_list)

            if row_solved:
                status = "[bold green]✔ Siz Çözdünüz[/bold green]"
            elif row_team_solved:
                status = "[bold blue]✔ Takım Çözdü[/bold blue]"
            else:
                status = "[red]○ Çözülmedi[/red]"
            table.add_row(
                _safe_markup_text(ch.get("id", "?")),
                _safe_markup_text(ch.get("name", "Unknown")),
                _safe_markup_text(ch.get("value", 0) if ch.get("value") is not None else 0),
                status,
                str(file_cnt) if file_cnt else "—",
            )

        console.print(table)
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
    content = f"[bold white]{_safe_markup_text(message)}[/bold white]"
    if details:
        content += f"\n[dim]{_safe_markup_text(details, preserve_newlines=True)}[/dim]"
    console.print(
        Panel(content, title="[bold red]✗  Error[/bold red]", style="red",
              expand=False, padding=(0, 2))
    )


def render_success(message: str, details: Optional[str] = None) -> None:
    """Render a success panel."""
    content = f"[bold white]{_safe_markup_text(message)}[/bold white]"
    if details:
        content += f"\n[dim]{_safe_markup_text(details, preserve_newlines=True)}[/dim]"
    console.print(
        Panel(content, title="[bold green]✔  Success[/bold green]", style="green",
              expand=False, padding=(0, 2))
    )


def render_info(message: str, details: Optional[str] = None) -> None:
    """Render an info panel."""
    content = f"[bold white]{_safe_markup_text(message)}[/bold white]"
    if details:
        content += f"\n[dim]{_safe_markup_text(details, preserve_newlines=True)}[/dim]"
    console.print(
        Panel(content, title="[bold blue]ℹ  Info[/bold blue]", style="blue",
              expand=False, padding=(0, 2))
    )


def render_warning(message: str, details: Optional[str] = None) -> None:
    """Render a warning panel."""
    content = f"[bold white]{_safe_markup_text(message)}[/bold white]"
    if details:
        content += f"\n[dim]{_safe_markup_text(details, preserve_newlines=True)}[/dim]"
    console.print(
        Panel(content, title="[bold yellow]⚠  Warning[/bold yellow]", style="yellow",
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
        "solve_py":  ("[yellow]solve.py[/yellow]",  "exploit script template"),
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
    """Print a bold cyan rule header."""
    from rich.rule import Rule

    console.print()
    console.print(Rule(f"[bold cyan]{_safe_markup_text(text)}[/bold cyan]", style="cyan"))
    console.print()


def print_loading(message: str) -> None:
    """Print a simple loading indicator (no spinner — use rich.status for live)."""
    console.print(f"[dim cyan]⠋[/dim cyan] {_safe_markup_text(message)}", end="\r")


def clear_line() -> None:
    """Clear the current terminal line."""
    console.print(" " * 100, end="\r")
