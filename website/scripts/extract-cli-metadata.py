"""Extract verified public Click command metadata from ../src/ctfshitcli/cli.py."""

import argparse
import json
import shlex
import subprocess
import tempfile
import sys
from pathlib import Path
from unittest.mock import patch

import click

WEBSITE_DIR = Path(__file__).resolve().parent.parent
REPO_SRC = WEBSITE_DIR.parent / "src"
OUT_FILE = WEBSITE_DIR / "src" / "data" / "commands.generated.json"

if str(REPO_SRC) not in sys.path:
    sys.path.insert(0, str(REPO_SRC))

from ctfshitcli.cli import cli  # noqa: E402
from ctfshitcli import __version__  # noqa: E402


def serialize_command(cmd: click.Command, name: str, prefix: str = "") -> dict:
    full_name = f"{prefix} {name}".strip()
    help_text = (cmd.help or cmd.short_help or "").strip()
    first_line = help_text.splitlines()[0] if help_text else ""

    params = []
    for p in cmd.params:
        if getattr(p, "hidden", False):
            continue
        opts = list(getattr(p, "opts", [])) + list(getattr(p, "secondary_opts", []))
        is_argument = isinstance(p, click.Argument)
        takes_value = not (getattr(p, "is_flag", False) or getattr(p, "count", False))
        params.append(
            {
                "name": p.name,
                "opts": [] if is_argument else opts,
                "kind": "argument" if is_argument else "option",
                "required": bool(p.required),
                "value": (p.metavar or p.human_readable_name) if is_argument else (
                    p.metavar or p.type.name.upper() if takes_value else ""
                ),
                "choices": list(p.type.choices) if isinstance(p.type, click.Choice) else [],
                "multiple": bool(p.multiple or p.nargs != 1),
            }
        )

    entry = {
        "name": full_name,
        "short_name": name,
        "hidden": bool(getattr(cmd, "hidden", False)),
        "help": first_line,
        "params": params,
    }
    if isinstance(cmd, click.Group):
        entry["subcommands"] = [
            serialize_command(sub, child_name, full_name)
            for child_name, sub in sorted(cmd.commands.items())
            if not getattr(sub, "hidden", False)
        ]
    else:
        entry["subcommands"] = []
    return entry


def verify_example(example: str) -> None:
    parts = shlex.split(example)
    if parts[:3] == ["python", "-m", "ctfshitcli.local_tui"]:
        if "--snapshot" not in parts[3:]:
            raise ValueError("The website demo must use a non-interactive snapshot")
        with tempfile.TemporaryDirectory() as temporary:
            subprocess.run(
                [sys.executable, *parts[1:], "--workspace", temporary],
                cwd=temporary, check=True, stdout=subprocess.PIPE, text=True,
                env={"PYTHONPATH": str(REPO_SRC), "XDG_CONFIG_HOME": temporary, "LC_ALL": "C.UTF-8"},
            )
        return
    if not parts or parts.pop(0) != "ctf":
        raise ValueError("Expected the ctf entry point")
    if parts[:1] == ["--lang"]:
        if len(parts) < 2 or parts[1] not in ("en", "tr"):
            raise ValueError("Invalid --lang value")
        parts = parts[2:]
    command = cli
    path = ["ctf"]
    while isinstance(command, click.Group) and parts and not parts[0].startswith("-"):
        name = parts.pop(0)
        command = command.commands.get(name)
        if command is None or command.hidden:
            raise ValueError("Unknown public command: " + " ".join([*path, name]))
        path.append(name)
    if parts == ["--help"]:
        return
    if isinstance(command, click.Group):
        raise ValueError("Missing subcommand: " + " ".join(path))
    # Supply a dummy value for interactive options so parsing never prompts.
    with patch.object(click.Option, "prompt_for_value", return_value="sample"):
        command.make_context(" ".join(path), parts).close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if the checked-in inventory is stale.")
    parser.add_argument("--check-examples", action="store_true", help="Parse a JSON list of examples from stdin.")
    args = parser.parse_args()
    root = serialize_command(cli, "")
    public_cmds = root["subcommands"]
    payload = {
        "package": "csl-ctfshitcli",
        "version": __version__,
        "entrypoint": "ctf",
        "public_count": len(public_cmds),
        "root_params": root["params"],
        "commands": public_cmds,
    }
    output = json.dumps(payload, indent=2) + "\n"
    if args.check:
        if not OUT_FILE.is_file() or OUT_FILE.read_text(encoding="utf-8") != output:
            parser.exit(1, "CLI metadata changed. Run npm run extract:cli in website/.\n")
    else:
        OUT_FILE.write_text(output, encoding="utf-8")
    if args.check_examples:
        for example in json.load(sys.stdin):
            try:
                verify_example(example)
            except (click.ClickException, ValueError, subprocess.CalledProcessError) as exc:
                parser.exit(1, f"Invalid website example {example!r}: {exc}\n")
    print(f"{len(public_cmds)} public commands {'verified' if args.check else 'extracted'}")


if __name__ == "__main__":
    main()
