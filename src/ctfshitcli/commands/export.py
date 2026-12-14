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
