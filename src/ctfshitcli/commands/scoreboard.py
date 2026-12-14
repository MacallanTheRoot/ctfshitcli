"""Real-time scoreboard tracking CLI command."""

from __future__ import annotations

import sys

import click

from ctfshitcli import cli_context
from ctfshitcli.exceptions import APIError
from ctfshitcli.ui_renderer import (
    console,
    print_header,
    render_error,
    render_info,
    render_success,
)


@click.command("track")
@click.option("--teams", "-t", multiple=True, help="Team name(s) to focus on.")
@click.option(
    "--limit",
    "-n",
    type=int,
    default=10,
    show_default=True,
    help="Number of teams to display.",
)
@click.pass_context
def cmd_track(ctx, teams, limit):
    """
    Real-time scoreboard tracking. Press Ctrl+C to stop.

    \b
    Examples:
      ctf track
      ctf track --teams "MyTeam" "Rivals" --limit 20
    """
    import asyncio

    from ctfshitcli.scoreboard_tracker import ScoreboardTracker, default_change_callback

    config = cli_context.load_config(ctx.obj)

    async def _run():
        from rich.status import Status

        async with cli_context.make_client(config) as api:
            tracker = ScoreboardTracker(
                api,
                poll_interval=config.poll_interval,
                target_teams=list(teams) or None,
            )
            tracker.add_callback(default_change_callback)
            print_header("Live Scoreboard Tracker")
            with Status("[cyan]Fetching scoreboard…[/cyan]", console=console):
                await tracker.fetch_and_display_scoreboard(limit=limit)
            render_success(
                "Tracking Active",
                f"Polling every {config.poll_interval}s. Ctrl+C to stop.",
            )
            await tracker.start_polling()
            try:
                while True:
                    await asyncio.sleep(1)
            except KeyboardInterrupt:
                console.print("\n[yellow]Stopping…[/yellow]")
                await tracker.stop_polling()
                render_info("Tracking Stopped", "Session ended.")
                return 0

    try:
        sys.exit(asyncio.run(_run()))
    except APIError as e:
        render_error("Tracking Failed", str(e))
        sys.exit(1)
