"""Local workspace profile management CLI commands (`ctf profile`)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import click


@click.group("profile")
def cmd_profile_group() -> None:
    """Organize named local CTF workspace references (no credential copying)."""


@cmd_profile_group.command("list")
def cmd_profile_list() -> None:
    """List registered local workspace profiles."""
    from rich.table import Table

    from ctfshitcli.security import redact_text
    from ctfshitcli.services.profiles import list_profiles
    from ctfshitcli.ui_renderer import _safe_markup_text, console, render_error, render_info

    try:
        result = list_profiles()
    except (ValueError, OSError) as exc:
        render_error("Profile Registry Error", str(exc))
        sys.exit(1)

    if not result.profiles:
        render_info(
            "No Profiles",
            "No local profiles registered yet. Run 'ctf profile add <name>' inside a workspace.",
        )
        return

    table = Table(
        title="[bold cyan]Local Workspace Profiles[/bold cyan]",
        border_style="bright_black",
        header_style="bold cyan",
        show_lines=False,
    )
    table.add_column("Active", width=6, justify="center")
    table.add_column("Name", style="bold white")
    table.add_column("Event", style="cyan")
    table.add_column("Workspace Path", style="dim")
    table.add_column("Status", style="green")

    for insp in result.profiles:
        marker = "*" if insp.is_active else ""
        event_disp = _safe_markup_text(redact_text(insp.event_name or "-"))
        ws_disp = _safe_markup_text(redact_text(str(insp.entry.workspace_path)))
        if insp.workspace_valid:
            status_txt = "[green]ready[/green]" + (" (cached)" if insp.cache_exists else "")
        else:
            status_txt = "[red]unavailable[/red]"
        table.add_row(marker, _safe_markup_text(insp.entry.name), event_disp, ws_disp, status_txt)

    console.print()
    console.print(table)
    console.print()


@cmd_profile_group.command("show")
@click.argument("name", required=False, default=None)
def cmd_profile_show(name: Optional[str]) -> None:
    """Inspect a named local profile (or the active profile)."""
    from rich.panel import Panel

    from ctfshitcli.security import redact_text, sanitize_url
    from ctfshitcli.services.profiles import show_profile
    from ctfshitcli.ui_renderer import _safe_markup_text, console, render_error

    try:
        insp = show_profile(name)
    except (KeyError, ValueError, OSError) as exc:
        render_error("Profile Inspection Failed", str(exc))
        sys.exit(1)

    origin_disp = _safe_markup_text(sanitize_url(insp.event_origin)) if insp.event_origin else "<unavailable>"
    lines = [
        f"[bold]Name:[/bold]         {_safe_markup_text(insp.entry.name)}"
        + (" [green](active)[/green]" if insp.is_active else ""),
        f"[bold]Workspace:[/bold]    {_safe_markup_text(redact_text(str(insp.entry.workspace_path)))}",
        f"[bold]Valid:[/bold]        {'yes' if insp.workspace_valid else 'no'}",
        f"[bold]Cache:[/bold]        {'present' if insp.cache_exists else 'missing'}",
        f"[bold]Event:[/bold]        {_safe_markup_text(redact_text(insp.event_name or '<not set>'))} ({origin_disp})",
        f"[bold]Default Flat:[/bold] {'yes' if insp.entry.default_flat else 'no'}",
    ]
    if insp.entry.description:
        lines.append(f"[bold]Description:[/bold]  {_safe_markup_text(redact_text(insp.entry.description))}")
    if insp.issues:
        lines.append(
            "[bold red]Issues:[/bold red]       "
            + "; ".join(_safe_markup_text(redact_text(i)) for i in insp.issues)
        )

    console.print()
    console.print(
        Panel(
            "\n".join(lines),
            title="[bold cyan]Local Profile[/bold cyan]",
            border_style="cyan",
            expand=False,
            padding=(1, 2),
        )
    )
    console.print()
    if not insp.workspace_valid:
        sys.exit(1)


@cmd_profile_group.command("add")
@click.argument("name")
@click.option(
    "--workspace",
    "-w",
    type=click.Path(path_type=Path),
    default=None,
    help="Absolute path to an existing CTF workspace (default: auto-detect from cwd).",
)
@click.option("--description", "-d", default="", help="Optional non-secret description.")
@click.option("--flat", "default_flat", is_flag=True, help="Set default_flat preference on this profile.")
@click.option("--force", is_flag=True, help="Update existing profile entry.")
@click.option("--use", "activate", is_flag=True, help="Also set this profile as active.")
def cmd_profile_add(
    name: str,
    workspace: Optional[Path],
    description: str,
    default_flat: bool,
    force: bool,
    activate: bool,
) -> None:
    """Register a local workspace under a profile name."""
    from ctfshitcli.security import redact_text
    from ctfshitcli.services.profiles import add_profile
    from ctfshitcli.ui_renderer import _safe_markup_text, render_error, render_success

    try:
        res = add_profile(
            name,
            workspace_path=workspace,
            description=description,
            default_flat=default_flat,
            force=force,
            activate=activate,
        )
    except (FileExistsError, FileNotFoundError, ValueError, OSError) as exc:
        render_error("Profile Add Failed", str(exc))
        sys.exit(1)

    render_success(
        f"Profile {res.action.capitalize()}",
        f"{_safe_markup_text(res.profile_name)} -> {_safe_markup_text(redact_text(str(res.workspace_path)))}",
    )


@cmd_profile_group.command("use")
@click.argument("name")
def cmd_profile_use(name: str) -> None:
    """Set the active local profile (validates workspace without network calls)."""
    from ctfshitcli.security import redact_text
    from ctfshitcli.services.profiles import use_profile
    from ctfshitcli.ui_renderer import _safe_markup_text, render_error, render_success

    try:
        res = use_profile(name)
    except (KeyError, FileNotFoundError, ValueError, OSError) as exc:
        render_error("Profile Selection Failed", str(exc))
        sys.exit(1)

    render_success(
        "Active Profile Updated",
        f"{_safe_markup_text(res.profile_name)} -> {_safe_markup_text(redact_text(str(res.workspace_path)))}",
    )


@cmd_profile_group.command("remove")
@click.argument("name")
def cmd_profile_remove(name: str) -> None:
    """Remove a profile entry from the local registry (never deletes workspace files)."""
    from ctfshitcli.services.profiles import remove_profile
    from ctfshitcli.ui_renderer import _safe_markup_text, render_error, render_success

    try:
        res = remove_profile(name)
    except (KeyError, ValueError, OSError) as exc:
        render_error("Profile Removal Failed", str(exc))
        sys.exit(1)

    render_success(
        "Profile Removed",
        f"Removed local profile '{_safe_markup_text(res.profile_name)}' (workspace files untouched).",
    )
