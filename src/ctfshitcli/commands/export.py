"""Workspace export CLI commands."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from ctfshitcli.ui_renderer import console, render_error, render_info, render_warning
from ctfshitcli.workspace_manager import find_workspace_root


@click.group("export")
def cmd_export_group():
    """Export workspace data."""
    pass


@cmd_export_group.command("writeups")
@click.option("--out", "-o", default="writeups.md", help="Output Markdown file.")
def cmd_export_writeups(out):
    """Export solved challenges to a Markdown writeup."""
    from ctfshitcli.writeup_exporter import export_writeups_detailed

    root = find_workspace_root()
    if not root:
        render_error("No Workspace", "Run 'ctf init' first.")
        sys.exit(1)

    result = export_writeups_detailed(root, Path(out))
    for warn in result.warnings[:5]:
        render_warning("Export Warning", warn)
    if result.success:
        console.print(f"\n[green]✔ Writeups exported: {result.exported_count} challenges[/green]")
        sys.exit(0)
    if result.status == "no_solved":
        render_info("No Solved Challenges", result.error or "No solved challenges found to export.")
    else:
        render_error("Export Failed", result.error or "Writeup export failed.")
    sys.exit(1)


@cmd_export_group.command("workspace")
@click.option("--output", "-o", "output_path", required=True, type=click.Path(path_type=Path), help="Destination .tar.gz bundle path.")
@click.option("--dry-run", is_flag=True, help="Validate the destination and preview included files without writing a bundle.")
@click.option("--overwrite", is_flag=True, help="Allow overwriting an existing output bundle.")
@click.option("--json", "json_output", is_flag=True, help="Emit structured JSON output without ANSI formatting.")
def cmd_export_workspace(
    output_path: Path,
    dry_run: bool = False,
    overwrite: bool = False,
    json_output: bool = False,
) -> None:
    """Export selected workspace metadata and documentation to a .tar.gz bundle."""
    from ctfshitcli.i18n import t
    from ctfshitcli.output_json import emit_json_document, serialize_export_result
    from ctfshitcli.services.portability import DOCUMENT_REDACTION_WARNING, export_workspace_bundle
    from ctfshitcli.ui_renderer import _safe_markup_text

    root = find_workspace_root() or Path.cwd()
    result = export_workspace_bundle(root, output_path, dry_run=dry_run, overwrite=overwrite)
    if json_output:
        emit_json_document(serialize_export_result(result))
    else:
        for warn in result.warnings:
            message = t("portability.documentation_warning") if warn == DOCUMENT_REDACTION_WARNING else warn
            render_warning(t("portability.export_title"), message)
    if not json_output and result.errors:
        for err in result.errors:
            render_error(t("portability.export_error_title"), err)
    elif not json_output:
        key = "portability.export_dry_run_ok" if result.dry_run else "portability.export_ok"
        render_info(
            t("portability.export_title"),
            t(key, count=len(result.files_included), bytes=result.total_bytes, path=str(result.bundle_path)),
        )
        if result.dry_run and result.files_included:
            for entry in result.files_included:
                console.print(f"  - {_safe_markup_text(entry.arcname)} ({entry.size_bytes} B)")
        console.print()
    if result.errors:
        sys.exit(1)
