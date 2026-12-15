"""Local diagnostics CLI command (`ctf doctor`)."""

from __future__ import annotations

import sys

import click


@click.command("doctor")
@click.option("--json", "as_json", is_flag=True, help="Output diagnostics as a single structured JSON document.")
@click.pass_context
def cmd_doctor(ctx: click.Context, as_json: bool) -> None:
    """Run read-only local environment, configuration, and cache diagnostics."""
    from ctfshitcli.services.diagnostics import run_local_diagnostics

    env_path = (ctx.obj or {}).get("env")
    report = run_local_diagnostics(env_path=env_path)
    if as_json:
        from ctfshitcli.output_json import emit_json_document, serialize_doctor_report

        emit_json_document(serialize_doctor_report(report))
    else:
        from ctfshitcli.ui_renderer import render_doctor_report

        render_doctor_report(report)
    sys.exit(report.exit_code)
