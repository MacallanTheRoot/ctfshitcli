"""CTF solution script listing and generation CLI commands."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from ctfshitcli.ui_renderer import console, render_error, render_success


@click.group("script")
def cmd_script_group():
    """Generate universal CTF solution scripts."""
    pass


@cmd_script_group.command("list")
def cmd_script_list():
    """List available CTF solution scripts."""
    from rich.table import Table as RTable

    from ctfshitcli.script_manager import get_available_scripts

    scripts_by_category = get_available_scripts()

    table = RTable(
        title="[bold cyan]🛠️ Available CTF Scripts[/bold cyan]",
        border_style="bright_black",
        header_style="bold cyan",
    )
    table.add_column("Category", style="bold yellow", width=15)
    table.add_column("Script Name", style="bold magenta", width=25)
    table.add_column("Description", style="white")

    for category, scripts in scripts_by_category.items():
        first = True
        for name, desc in scripts.items():
            if first:
                table.add_row(category, name, desc)
                first = False
            else:
                table.add_row("", name, desc)

    console.print(table)
    return 0


@cmd_script_group.command("generate")
@click.argument("script_name")
@click.option(
    "--out",
    "-o",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="Output directory (default: cwd).",
)
@click.option("--force", "-f", is_flag=True, help="Overwrite existing script file.")
def cmd_script_generate(script_name, out, force):
    """Generate a specific CTF solution script in the current directory."""
    from ctfshitcli.script_manager import generate_script

    dest = out or Path.cwd()
    try:
        file_path = generate_script(script_name, dest, force=force)
        render_success("Script Generated", f"Saved to {file_path}")
        sys.exit(0)
    except FileExistsError as e:
        render_error("File Exists", str(e))
        sys.exit(1)
    except ValueError as e:
        render_error("Generation Failed", str(e))
        from ctfshitcli.script_manager import get_available_scripts

        available = []
        for cat_scripts in get_available_scripts().values():
            available.extend(cat_scripts.keys())
        console.print(f"[dim]Available scripts: {', '.join(available)}[/dim]")
        sys.exit(1)
    except Exception as e:
        render_error("Error", f"Failed to generate script: {e}")
        sys.exit(1)
