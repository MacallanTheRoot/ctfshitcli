"""Offline cache synchronization CLI command."""

from __future__ import annotations

import asyncio
import sys

import click

from ctfshitcli import cli_context
from ctfshitcli.api_client import APIError
from ctfshitcli.offline_cache import OfflineCache, OfflineCacheError, canonical_event_origin
from ctfshitcli.ui_renderer import console, render_error, render_success, render_warning
from ctfshitcli.workspace_manager import find_workspace_root


@click.command("sync")
@click.option("--offline", is_flag=True, help="Sync challenges to offline cache.")
@click.pass_context
def cmd_sync(ctx, offline):
    """Sync workspace data."""
    if not offline:
        render_error("Missing Option", "Currently only --offline sync is supported.")
        sys.exit(1)

    config = cli_context.load_config(ctx.obj)
    root = find_workspace_root()
    if not root:
        render_error("No Workspace", "Run 'ctf init' first.")
        sys.exit(1)

    async def _run():
        import sqlite3

        from rich.status import Status

        from ctfshitcli.api_client import AuthenticationError
        from ctfshitcli.challenge_scraper import ChallengeScraper

        async with cli_context.make_client(config) as api:
            scraper = ChallengeScraper(api)
            with Status("[cyan]Fetching for offline cache…[/cyan]", console=console):
                try:
                    challenges = await scraper.fetch_challenges(use_cache=False)
                except APIError as e:
                    render_error("Fetch Failed", str(e))
                    return 1

                team_solves = None
                try:
                    team_info = await api.get_team_solves()
                    if isinstance(team_info, dict) and isinstance(team_info.get("solves"), list):
                        parsed_ids = set()
                        for item in team_info["solves"]:
                            if isinstance(item, dict):
                                cid = item.get("challenge_id")
                                if isinstance(cid, int) and not isinstance(cid, bool) and cid > 0:
                                    parsed_ids.add(cid)
                        team_solves = parsed_ids
                except AuthenticationError as e:
                    render_error("Fetch Failed", str(e))
                    return 1
                except APIError as e:
                    render_warning("Team Solves Unavailable", f"Continuing without team solve data: {e}")

            try:
                expected_origin = canonical_event_origin(config.ctf_url)
                with OfflineCache(root, expected_origin=expected_origin) as cache:
                    count = cache.replace_snapshot(
                        challenges,
                        solved_team_ids=team_solves,
                        event_origin=expected_origin,
                        event_name=config.ctf_name,
                    )
            except (OfflineCacheError, sqlite3.Error, OSError, ValueError) as e:
                render_error("Sync Failed", str(e))
                return 1

            render_success("Sync Complete", f"Cached {count} challenges.")
            return 0

    sys.exit(asyncio.run(_run()))
