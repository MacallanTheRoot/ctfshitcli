"""Static shell autocompletion script generation (`ctf completion`)."""

from __future__ import annotations

import sys

import click

_SUPPORTED_SHELLS = ("bash", "zsh", "fish")


@click.command("completion")
@click.argument("shell", type=click.Choice(_SUPPORTED_SHELLS, case_sensitive=False))
@click.pass_context
def cmd_completion(ctx: click.Context, shell: str) -> None:
    """
    Output a static shell autocompletion script for Bash, Zsh, or Fish.

    \b
    User-initiated setup (adds no files automatically):
      Bash (~/.bashrc):
        eval "$(_CTF_COMPLETE=bash_source ctf)"
        # or: ctf completion bash > ~/.local/share/bash-completion/completions/ctf

      Zsh (~/.zshrc):
        eval "$(_CTF_COMPLETE=zsh_source ctf)"
        # or: ctf completion zsh > ~/.zfunc/_ctf

      Fish (~/.config/fish/completions/ctf.fish):
        ctf completion fish > ~/.config/fish/completions/ctf.fish
    """
    from click.shell_completion import get_completion_class

    target_shell = shell.lower()
    comp_cls = get_completion_class(target_shell)
    if comp_cls is None:
        raise click.UsageError(f"Unsupported shell: {shell}", ctx=ctx)

    root_cmd = ctx.find_root().command
    comp = comp_cls(root_cmd, {}, "ctf", "_CTF_COMPLETE")
    script = comp.source()
    if not script.endswith("\n"):
        script += "\n"
    sys.stdout.write(script)
    sys.stdout.flush()
