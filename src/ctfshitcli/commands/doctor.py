"""Local diagnostics CLI command (`ctf doctor`)."""

from __future__ import annotations

import sys

import click


@click.command("doctor")
@click.pass_context
def cmd_doctor(ctx: click.Context) -> None:
    """Run read-only local environment, configuration, and cache diagnostics."""
    from ctfshitcli.services.diagnostics import run_local_diagnostics
    from ctfshitcli.ui_renderer import render_doctor_report

    env_path = (ctx.obj or {}).get("env")
    report = run_local_diagnostics(env_path=env_path)
    render_doctor_report(report)
    sys.exit(report.exit_code)
