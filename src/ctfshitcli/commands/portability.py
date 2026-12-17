"""Local workspace bundle import commands (`ctf import workspace`)."""

from __future__ import annotations

import sys
from pathlib import Path

import click


@click.group("import")
def cmd_import_group() -> None:
    """Import portable workspace bundles."""


@cmd_import_group.command("workspace")
@click.option("--input", "bundle_path", required=True, type=click.Path(path_type=Path), help="Path to the .tar.gz workspace bundle.")
@click.option("--dest", "dest_path", default=Path("."), type=click.Path(path_type=Path), show_default=True, help="Destination workspace directory.")
@click.option("--dry-run", is_flag=True, help="Validate bundle and preview planned files without writing.")
@click.option("--json", "json_output", is_flag=True, help="Emit structured JSON output without ANSI formatting.")
def cmd_import_workspace(
    bundle_path: Path,
    dest_path: Path,
    dry_run: bool = False,
    json_output: bool = False,
) -> None:
    """Validate and import a positive-inclusion workspace bundle."""
    from ctfshitcli.i18n import t
    from ctfshitcli.output_json import emit_json_document, serialize_import_result
    from ctfshitcli.services.portability import import_workspace_bundle
    from ctfshitcli.ui_renderer import console, render_error, render_info, render_warning

    result = import_workspace_bundle(bundle_path=bundle_path, destination_root=dest_path, dry_run=dry_run)
    if json_output:
        emit_json_document(serialize_import_result(result))
    else:
        for warning in result.warnings:
            render_warning(t("portability.import_title"), warning)
    if not json_output and result.errors:
        for err in result.errors:
            render_error(t("portability.import_error_title"), err)
    elif not json_output:
        key = "portability.import_dry_run_ok" if result.dry_run else "portability.import_ok"
        render_info(
            t("portability.import_title"),
            t(
                key,
                count=len(result.files_planned) if result.dry_run else result.files_written,
                dest=str(result.destination_root),
            ),
        )
        console.print()
    if result.errors:
        sys.exit(1)
