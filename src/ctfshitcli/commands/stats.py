"""Read-only local workspace and team statistics command (`ctf stats`)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import click


@click.command("stats")
@click.option("--json", "json_output", is_flag=True, help="Emit structured JSON output without ANSI formatting.")
@click.option("--profile", "profile_name", default=None, help="Inspect statistics for a registered local profile.")
@click.pass_context
def cmd_stats(ctx: click.Context, json_output: bool = False, profile_name: Optional[str] = None) -> None:
    """Show read-only local workspace and team statistics."""
    from ctfshitcli.output_json import emit_json_document, serialize_stats_report
    from ctfshitcli.services.stats import collect_workspace_stats
    from ctfshitcli.ui_renderer import render_stats_report

    env_path = (ctx.obj or {}).get("env")
    report = collect_workspace_stats(cwd=Path.cwd(), env_path=env_path, profile=profile_name)
    if json_output:
        emit_json_document(serialize_stats_report(report))
    else:
        render_stats_report(report)
    if report.errors:
        sys.exit(1)
