"""Watch daemon CLI command."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from ctfshitcli import cli_context
from ctfshitcli.ui_renderer import render_error
from ctfshitcli.workspace_manager import find_workspace_root


@click.command("watch")
@click.option("--all", "-a", "watch_all", is_flag=True, help="Watch entire workspace.")
@click.pass_context
def cmd_watch(ctx, watch_all):
    """Watch for flag.txt changes and auto-submit."""
    import asyncio

    from ctfshitcli.watch_daemon import start_watch_daemon

    config = cli_context.load_config(ctx.obj)
    root = find_workspace_root()
    if not root:
        render_error("No Workspace", "Run 'ctf init' first.")
        sys.exit(1)

    target_dir = root if watch_all else Path.cwd()

    async def _run():
        async with cli_context.make_client(config) as api:
            await start_watch_daemon(target_dir, api, config, workspace_root=root)
        return 0

    try:
        sys.exit(asyncio.run(_run()))
    except ValueError as e:
        render_error("Watch Configuration Error", str(e))
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(0)
