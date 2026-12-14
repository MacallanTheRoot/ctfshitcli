"""Offline cache synchronization CLI command."""

from __future__ import annotations

import sys

import click

from ctfshitcli import cli_context
from ctfshitcli.exceptions import APIError, OfflineCacheError
from ctfshitcli.ui_renderer import console, render_error, render_success, render_warning
from ctfshitcli.workspace_manager import find_workspace_root


@click.command("sync")
@click.option("--offline", is_flag=True, help="Sync challenges to offline cache.")
@click.pass_context
def cmd_sync(ctx, offline):
    """Sync workspace data."""
    import asyncio
    import sqlite3

    from ctfshitcli.services.synchronization import sync_offline_cache

    if not offline:
        render_error("Missing Option", "Currently only --offline sync is supported.")
        sys.exit(1)

    config = cli_context.load_config(ctx.obj)
    root = find_workspace_root()
    if not root:
        render_error("No Workspace", "Run 'ctf init' first.")
        sys.exit(1)

    async def _run() -> int:
        from rich.status import Status

        async with cli_context.make_client(config) as api:
            with Status("[cyan]Fetching for offline cache…[/cyan]", console=console):
                try:
                    result = await sync_offline_cache(
                        api,
                        workspace_root=root,
                        ctf_url=config.ctf_url,
                        ctf_name=config.ctf_name,
                        on_warning=lambda msg: render_warning("Team Solves Unavailable", msg),
                    )
                except APIError as exc:
                    render_error("Fetch Failed", str(exc))
                    return 1
                except (OfflineCacheError, sqlite3.Error, OSError, ValueError) as exc:
                    render_error("Sync Failed", str(exc))
                    return 1

        render_success("Sync Complete", f"Cached {result.cached_count} challenges.")
        return 0

    sys.exit(asyncio.run(_run()))
