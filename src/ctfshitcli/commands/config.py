"""Configuration display, validation, and update CLI commands."""

from __future__ import annotations

import asyncio
import sys

import click
from rich.markup import escape

from ctfshitcli import cli_context
from ctfshitcli.offline_cache import canonical_event_origin, inspect_cache
from ctfshitcli.security import is_sensitive_config_key, redact_value, sanitize_url
from ctfshitcli.ui_renderer import (
    _safe_markup_text,
    console,
    print_header,
    render_config_panel,
    render_error,
    render_success,
    render_warning,
)
from ctfshitcli.workspace_manager import (
    CONFIG_KEY_ALIASES,
    find_workspace_root,
    update_workspace_config,
)


@click.command("config")
@click.pass_context
def cmd_config(ctx):
    """Display and validate current configuration."""
    config = cli_context.load_config(ctx.obj)
    print_header("Configuration")
    render_config_panel(config)

    async def _run():
        from rich.status import Status

        async with cli_context.make_client(config) as api:
            with Status("[cyan]Validating token…[/cyan]", console=console):
                valid = await api.check_token_validity()
        if valid:
            render_success("Token Valid", "API token is active.")
            return 0
        render_error(
            "Invalid Token",
            "Token is invalid or expired.\nUpdate it with: ctf set token --prompt",
        )
        return 1

    sys.exit(asyncio.run(_run()))


def _render_config_key_aliases() -> None:
    from rich.table import Table as RTable

    t = RTable(border_style="bright_black", header_style="bold cyan", show_header=True)
    t.add_column("Alias", style="cyan", width=16)
    t.add_column("Config Key", style="white", width=16)
    for alias, canon in sorted(CONFIG_KEY_ALIASES.items()):
        if alias != canon:
            t.add_row(alias, canon)
    console.print(t)


def _prompt_config_value(canonical_key: str) -> str:
    if sys.stdin.isatty():
        entered = click.prompt(
            f"Enter value for {canonical_key}",
            hide_input=is_sensitive_config_key(canonical_key),
        )
    else:
        line = sys.stdin.readline()
        if not line:
            raise click.Abort()
        entered = line.rstrip("\r\n")

    if not entered.strip():
        raise click.Abort()
    return entered


@click.command("set")
@click.argument("key")
@click.argument("value", required=False, default=None)
@click.option(
    "--prompt",
    "-p",
    is_flag=True,
    help="Prompt interactively for VALUE (input is hidden for sensitive keys to avoid shell history exposure).",
)
@click.pass_context
def cmd_set(ctx, key, value, prompt):
    """
    Update a single config value in the workspace .ctf_config.json.

    \b
    Keys (aliases accepted):
      token   / ctf_token           — API token (sensitive)
      llm     / llm_api_key         — External AI API key (sensitive)
      discord / discord_webhook_url — Discord webhook URL (sensitive)
      url     / ctf_url             — CTFd platform URL
      name    / ctf_name            — CTF event name
      timeout / api_timeout         — Request timeout in seconds
      retries / max_retries         — Max retry attempts
      poll    / poll_interval       — Scoreboard poll interval in seconds
      log     / log_level           — Log level (DEBUG/INFO/WARNING/ERROR)
      flag_format                   — Flag format template (e.g. CTF{})

    \b
    Prefer --prompt for sensitive keys so secrets are not recorded in shell history
    or process arguments; positional VALUE remains supported for backward compatibility.

    \b
    Examples:
      ctf set token --prompt              # hidden interactive secret entry
      ctf set token ctfd_abc123...        # legacy positional update
      ctf set url https://ctf.example.com # fix the base URL
      ctf set timeout 30                  # increase request timeout
      ctf set name "My CTF 2025"          # rename the event
    """
    if prompt and value is not None:
        raise click.UsageError("Cannot pass both VALUE and --prompt.", ctx=ctx)
    if not prompt and value is None:
        raise click.UsageError("Missing argument 'VALUE'. Provide VALUE or pass --prompt.", ctx=ctx)

    if prompt:
        canonical_hint = CONFIG_KEY_ALIASES.get(key.lower().replace("-", "_"))
        if canonical_hint is None:
            valid = sorted(set(CONFIG_KEY_ALIASES.keys()))
            render_error(
                "Invalid Key or Value",
                f"Unknown config key {key!r}.\nValid keys: {', '.join(valid)}",
            )
            _render_config_key_aliases()
            sys.exit(1)
        try:
            value = _prompt_config_value(canonical_hint)
        except (click.Abort, KeyboardInterrupt, EOFError):
            render_warning("Cancelled", "Configuration update aborted; no changes were written.")
            sys.exit(1)

    if value is None:
        raise click.UsageError("Missing argument 'VALUE'. Provide VALUE or pass --prompt.", ctx=ctx)

    try:
        canonical, written = update_workspace_config(key, value)
    except FileNotFoundError as e:
        render_error("Workspace Not Found", str(e))
        sys.exit(1)
    except ValueError as e:
        render_error("Invalid Key or Value", str(e))
        _render_config_key_aliases()
        sys.exit(1)
    except OSError as e:
        render_error("Configuration Write Failed", str(e))
        sys.exit(1)

    if is_sensitive_config_key(canonical):
        display = escape(redact_value(written, empty_placeholder="<empty>"))
    elif canonical == "ctf_url":
        display = escape(sanitize_url(str(written)))
    else:
        display = _safe_markup_text(written)

    console.print(
        f"\n[bold green]✔[/bold green]  [bold]{canonical}[/bold] "
        f"updated → [cyan]{display}[/cyan]\n"
    )
    if canonical == "ctf_url":
        ws_root = find_workspace_root()
        if ws_root is not None:
            try:
                new_origin = canonical_event_origin(str(written))
                insp = inspect_cache(ws_root, expected_origin=new_origin)
                if insp.status == "identity_mismatch":
                    render_warning(
                        "Offline Cache Mismatch",
                        "Existing ctf_cache.db belongs to a different event origin and will not be reused for this URL. "
                        "Back up or remove ctf_cache.db (and any -wal/-shm sidecars) before running 'ctf sync --offline' for the new event.",
                    )
            except ValueError:
                pass
    console.print(
        "[dim]Run [bold]ctf config[/bold] to verify, "
        "or [bold]ctf list[/bold] to test the connection.[/dim]\n"
    )
