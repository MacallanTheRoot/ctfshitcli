"""AI challenge analysis CLI commands."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING, Optional

import click

from ctfshitcli import cli_context
from ctfshitcli.exceptions import WorkspaceConfigError
from ctfshitcli.ui_renderer import render_error

if TYPE_CHECKING:
    from ctfshitcli.config_manager import ConfigManager


@click.group("ai")
def cmd_ai_group():
    """Otonom AI Analysis and Strategy."""
    pass


@cmd_ai_group.command("analyze")
@click.option(
    "--dry-run",
    is_flag=True,
    help="Preview files and outbound payload locally without contacting any AI provider.",
)
@click.option(
    "--yes",
    "-y",
    is_flag=True,
    help="Authorize external AI transmission without an interactive confirmation prompt.",
)
@click.pass_context
def cmd_ai_analyze(ctx, dry_run, yes):
    """Analyze the current challenge directory with AI."""
    import asyncio

    from ctfshitcli.config_manager import load_from_env, resolve_config

    config: Optional[ConfigManager] = None
    if dry_run:
        env_path = (ctx.obj or {}).get("env")
        try:
            config = load_from_env(env_path) if env_path else resolve_config()
        except WorkspaceConfigError as e:
            render_error("Configuration Invalid", str(e))
            sys.exit(1)
        except (FileNotFoundError, ValueError) as e:
            if env_path is not None:
                render_error("Configuration Invalid", str(e))
                sys.exit(1)
            config = None
    else:
        config = cli_context.load_config(ctx.obj)

    api_key = config.llm_api_key if config is not None else ""
    if not dry_run and not api_key:
        render_error(
            "API Key Missing",
            "LLM API Key eksik. Lütfen .env dosyanıza LLM_API_KEY ekleyin veya "
            "'ctf set llm_api_key --prompt' komutunu kullanın.",
        )
        sys.exit(1)

    extra_secrets = ()
    flag_format = ""
    if config is not None:
        extra_secrets = tuple(
            s
            for s in (config.llm_api_key, config.api_token, config.discord_webhook_url)
            if isinstance(s, str) and s.strip()
        )
        flag_format = config.flag_format

    cwd = Path.cwd()

    async def _run():
        from ctfshitcli.ai_assistant import analyze_challenge_with_llm

        success = await analyze_challenge_with_llm(
            cwd,
            api_key,
            dry_run=dry_run,
            auto_approve=yes,
            extra_secrets=extra_secrets,
            flag_format=flag_format,
        )
        return 0 if success else 1

    sys.exit(asyncio.run(_run()))
