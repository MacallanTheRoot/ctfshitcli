"""Local workspace status CLI command (`ctf status`)."""

from __future__ import annotations

import sys

import click


@click.command("status")
@click.pass_context
def cmd_status(ctx: click.Context) -> None:
    """Display a read-only summary of the current local workspace and offline cache."""
    from ctfshitcli.services.status import collect_workspace_status
    from ctfshitcli.ui_renderer import render_status_report

    env_path = (ctx.obj or {}).get("env")
    report = collect_workspace_status(env_path=env_path)
    render_status_report(report)
    sys.exit(report.exit_code)
