"""Local workspace status CLI command (`ctf status`)."""

from __future__ import annotations

import sys

import click


@click.command("status")
@click.option("--json", "as_json", is_flag=True, help="Output workspace status as a single structured JSON document.")
@click.pass_context
def cmd_status(ctx: click.Context, as_json: bool) -> None:
    """Display a read-only summary of the current local workspace and offline cache."""
    from ctfshitcli.services.status import collect_workspace_status

    env_path = (ctx.obj or {}).get("env")
    report = collect_workspace_status(env_path=env_path)
    if as_json:
        from ctfshitcli.output_json import emit_json_document, serialize_status_report

        emit_json_document(serialize_status_report(report))
    else:
        from ctfshitcli.ui_renderer import render_status_report

        render_status_report(report)
    sys.exit(report.exit_code)
