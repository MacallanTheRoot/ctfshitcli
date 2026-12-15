"""Local workspace status CLI command (`ctf status`)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import click


@click.command("status")
@click.option("--json", "as_json", is_flag=True, help="Output workspace status as a single structured JSON document.")
@click.option("--profile", default=None, help="Inspect a registered local profile workspace (read-only).")
@click.pass_context
def cmd_status(ctx: click.Context, as_json: bool, profile: Optional[str]) -> None:
    """Display a read-only summary of the current local workspace and offline cache."""
    from ctfshitcli.services.status import collect_workspace_status

    env_path = (ctx.obj or {}).get("env")
    target_cwd: Optional[Path] = None
    if profile is not None:
        from ctfshitcli.services.profiles import resolve_profile_workspace

        try:
            target_cwd = resolve_profile_workspace(profile)
        except (KeyError, FileNotFoundError, ValueError, OSError) as exc:
            if as_json:
                from ctfshitcli.models import WorkspaceStatusReport
                from ctfshitcli.output_json import emit_json_document, serialize_status_report

                err_report = WorkspaceStatusReport(
                    status="error",
                    exit_code=1,
                    workspace_found=False,
                    workspace_root=None,
                    cwd=Path.cwd(),
                    config_source="invalid",
                    errors=(str(exc),),
                )
                emit_json_document(serialize_status_report(err_report))
            else:
                from ctfshitcli.i18n import t
                from ctfshitcli.security import redact_text
                from ctfshitcli.ui_renderer import render_error

                render_error(t("status.profile_error_title"), redact_text(str(exc)))
            sys.exit(1)

    report = collect_workspace_status(cwd=target_cwd, env_path=env_path)
    if as_json:
        from ctfshitcli.output_json import emit_json_document, serialize_status_report

        emit_json_document(serialize_status_report(report))
    else:
        from ctfshitcli.ui_renderer import render_status_report

        render_status_report(report)
    sys.exit(report.exit_code)
