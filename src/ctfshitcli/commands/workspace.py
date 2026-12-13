"""Workspace initialization and challenge scaffolding CLI commands."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from ctfshitcli import cli_context
from ctfshitcli.ui_renderer import (
    console,
    render_challenge_added,
    render_error,
    render_warning,
    render_workspace_init,
)
from ctfshitcli.workspace_manager import add_challenge, init_workspace


@click.command("init")
@click.argument("ctf_url")
@click.option("--token", "-t", prompt="API Token", hide_input=True, help="CTFd API token.")
@click.option("--name", "-n", default="", help="CTF event name (also used to name the workspace folder).")
@click.option("--force", "-f", is_flag=True, help="Overwrite existing config.")
@click.option(
    "--path",
    "-p",
    default=None,
    type=click.Path(file_okay=False, path_type=Path),
    help="Workspace directory. Auto-derived from --name when omitted (default: ./ctf-workspace).",
)
@click.pass_context
def cmd_init(ctx, ctf_url, token, name, force, path):
    """
    Initialize a CTF workspace directory.

    \b
    If --path is omitted, the folder name is derived from --name (slugified)
    or defaults to './ctf-workspace'. The directory is created automatically.

    \b
    Creates inside the workspace:
      .ctf_config.json  — URL, token, settings
      flags.csv         — flag log
      notes/            — notes directory

    \b
    Examples:
      ctf init https://ctf.example.com -t ctfd_...
      ctf init https://ctf.example.com -t ctfd_... --name "PicoCTF 2025"
      ctf init https://ctf.example.com -t ctfd_... --path ./my-workspace
    """
    if path is None:
        folder = cli_context.slugify(name) if name.strip() else "ctf-workspace"
        workspace = Path.cwd() / folder
    else:
        workspace = Path(path).resolve()

    workspace.mkdir(parents=True, exist_ok=True)
    ctf_name = name.strip() or "My CTF"

    try:
        init_workspace(workspace, ctf_url, token, ctf_name, force)
        render_workspace_init(workspace, ctf_name, ctf_url)

        try:
            rel = workspace.relative_to(Path.cwd())
        except ValueError:
            rel = workspace
        console.print(
            f"\n[bold cyan]Next:[/bold cyan]  [bold]cd {rel}[/bold]\n"
        )

    except FileExistsError as e:
        render_warning("Already Initialized", str(e))
        sys.exit(1)
    except (ValueError, OSError) as e:
        render_error("Init Failed", str(e))
        sys.exit(1)


@click.command("add")
@click.argument("challenge_path")
@click.option("--id", "-i", "challenge_id", type=int, default=None, help="CTFd challenge ID.")
@click.option("--points", "-p", type=int, default=None, help="Point value.")
@click.option("--desc", "-d", default="", help="Pre-fill README description.")
@click.option("--lang", "-l", default="python", help="Language template (python, pwn, web).")
@click.pass_context
def cmd_add(ctx, challenge_path, challenge_id, points, desc, lang):
    """
    Scaffold a challenge directory with templates.

    \b
    Format: <category>/<name>
    Examples:
      ctf add web/easy-sqli
      ctf add crypto/rsa-basics --id 12 --points 300

    \b
    Creates:
      <category>/<name>/README.md       — notes template
      <category>/<name>/solve.py        — exploit template
      <category>/<name>/.challenge.json — metadata
    """
    try:
        created = add_challenge(challenge_path, challenge_id, points, desc, lang=lang)
        render_challenge_added(created["root"], created)
    except FileNotFoundError as e:
        render_error("Workspace Not Found", str(e))
        sys.exit(1)
    except ValueError as e:
        render_error("Invalid Path", str(e))
        sys.exit(1)
    except OSError as e:
        render_error("Challenge Setup Failed", str(e))
        sys.exit(1)
