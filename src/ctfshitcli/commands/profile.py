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

    from ctfshitcli.i18n import t
    from ctfshitcli.security import redact_text
    from ctfshitcli.services.profiles import list_profiles
    from ctfshitcli.terminal_theme import THEME_TOKENS, glyphs_for_console
    from ctfshitcli.ui_renderer import _safe_markup_text, console, render_error, render_info

    try:
        result = list_profiles()
    except (ValueError, OSError) as exc:
        render_error(t("profile.err.registry_title"), redact_text(str(exc)))
        sys.exit(1)

    if not result.profiles:
        render_info(
            t("profile.no_profiles_title"),
            t("profile.no_profiles_detail"),
        )
        return

    glyphs = glyphs_for_console(console)
    table = Table(
        title=f"[{THEME_TOKENS['heading']}]{t('profile.table.title')}[/{THEME_TOKENS['heading']}]",
        border_style=str(THEME_TOKENS["border_subtle"]),
        header_style=str(THEME_TOKENS["table_header"]),
        show_lines=False,
    )
    table.add_column(t("profile.col.active"), width=6, justify="center")
    table.add_column(t("profile.col.name"), style=str(THEME_TOKENS["primary"]))
    table.add_column(t("profile.col.event"), style=str(THEME_TOKENS["accent_secondary"]))
    table.add_column(t("profile.col.workspace"), style=str(THEME_TOKENS["muted"]))
    table.add_column(t("profile.col.status"))

    for insp in result.profiles:
        marker = glyphs.active if insp.is_active else ""
        event_disp = _safe_markup_text(redact_text(insp.event_name or glyphs.dash))
        ws_disp = _safe_markup_text(redact_text(str(insp.entry.workspace_path)))
        if insp.workspace_valid:
            ok_style = THEME_TOKENS["success"]
            cached_sfx = t("profile.status.cached_suffix") if insp.cache_exists else ""
            status_txt = f"[{ok_style}]{t('profile.status.ready')}[/{ok_style}]{cached_sfx}"
        else:
            err_style = THEME_TOKENS["error"]
            status_txt = f"[{err_style}]{t('profile.status.unavailable')}[/{err_style}]"
        table.add_row(marker, _safe_markup_text(insp.entry.name), event_disp, ws_disp, status_txt)

    console.print()
    console.print(table)
    console.print()


@cmd_profile_group.command("show")
@click.argument("name", required=False, default=None)
def cmd_profile_show(name: Optional[str]) -> None:
    """Inspect a named local profile (or the active profile)."""
    from rich.panel import Panel

    from ctfshitcli.i18n import t
    from ctfshitcli.security import redact_text, sanitize_url
    from ctfshitcli.services.profiles import show_profile
    from ctfshitcli.terminal_theme import THEME_TOKENS
    from ctfshitcli.ui_renderer import _safe_markup_text, console, render_error

    try:
        insp = show_profile(name)
    except (KeyError, ValueError, OSError) as exc:
        render_error(t("profile.err.inspect_title"), redact_text(str(exc)))
        sys.exit(1)

    origin_disp = (
        _safe_markup_text(sanitize_url(insp.event_origin))
        if insp.event_origin
        else t("status.val.unavailable")
    )
    ok_style = THEME_TOKENS["success"]
    lines = [
        f"[bold]{t('profile.show.label.name')}[/bold]         {_safe_markup_text(insp.entry.name)}"
        + (f" [{ok_style}]{t('profile.show.active_tag')}[/{ok_style}]" if insp.is_active else ""),
        f"[bold]{t('profile.show.label.workspace')}[/bold]    {_safe_markup_text(redact_text(str(insp.entry.workspace_path)))}",
        f"[bold]{t('profile.show.label.valid')}[/bold]        "
        + (t("profile.show.val.yes") if insp.workspace_valid else t("profile.show.val.no")),
        f"[bold]{t('profile.show.label.cache')}[/bold]        "
        + (t("profile.show.val.present") if insp.cache_exists else t("profile.show.val.missing")),
        f"[bold]{t('profile.show.label.event')}[/bold]        "
        f"{_safe_markup_text(redact_text(insp.event_name or t('status.val.not_set')))} ({origin_disp})",
        f"[bold]{t('profile.show.label.default_flat')}[/bold] "
        + (t("profile.show.val.yes") if insp.entry.default_flat else t("profile.show.val.no")),
    ]
    if insp.entry.description:
        lines.append(
            f"[bold]{t('profile.show.label.description')}[/bold]  "
            f"{_safe_markup_text(redact_text(insp.entry.description))}"
        )
    if insp.issues:
        err_style = THEME_TOKENS["error"]
        lines.append(
            f"[{err_style}]{t('profile.show.label.issues')}[/{err_style}]       "
            + "; ".join(_safe_markup_text(redact_text(i)) for i in insp.issues)
        )

    console.print()
    console.print(
        Panel(
            "\n".join(lines),
            title=f"[{THEME_TOKENS['heading']}]{t('profile.show.title')}[/{THEME_TOKENS['heading']}]",
            border_style=str(THEME_TOKENS["border"]),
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
    from ctfshitcli.i18n import t
    from ctfshitcli.security import redact_text
    from ctfshitcli.services.profiles import add_profile
    from ctfshitcli.ui_renderer import render_error, render_success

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
        render_error(t("profile.err.add_title"), redact_text(str(exc)))
        sys.exit(1)

    title = t("profile.ok.updated_title") if res.action == "updated" else t("profile.ok.added_title")
    render_success(
        title,
        f"{res.profile_name} -> {redact_text(str(res.workspace_path))}",
    )


@cmd_profile_group.command("use")
@click.argument("name")
def cmd_profile_use(name: str) -> None:
    """Set the active local profile (validates workspace without network calls)."""
    from ctfshitcli.i18n import t
    from ctfshitcli.security import redact_text
    from ctfshitcli.services.profiles import use_profile
    from ctfshitcli.ui_renderer import render_error, render_success

    try:
        res = use_profile(name)
    except (KeyError, FileNotFoundError, ValueError, OSError) as exc:
        render_error(t("profile.err.use_title"), redact_text(str(exc)))
        sys.exit(1)

    render_success(
        t("profile.ok.activated_title"),
        f"{res.profile_name} -> {redact_text(str(res.workspace_path))}",
    )


@cmd_profile_group.command("remove")
@click.argument("name")
def cmd_profile_remove(name: str) -> None:
    """Remove a profile entry from the local registry (never deletes workspace files)."""
    from ctfshitcli.i18n import t
    from ctfshitcli.security import redact_text
    from ctfshitcli.services.profiles import remove_profile
    from ctfshitcli.ui_renderer import render_error, render_success

    try:
        res = remove_profile(name)
    except (KeyError, ValueError, OSError) as exc:
        render_error(t("profile.err.remove_title"), redact_text(str(exc)))
        sys.exit(1)

    render_success(
        t("profile.ok.removed_title"),
        t("profile.ok.removed_detail", name=res.profile_name),
    )
