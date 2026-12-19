"""Challenge hint listing and unlocking CLI commands."""

from __future__ import annotations

import sys

import click

from ctfshitcli import cli_context
from ctfshitcli.ui_renderer import render_error
from ctfshitcli.workspace_manager import detect_challenge_context, portable_event_matches


@click.group("hint")
def cmd_hint_group():
    """Manage challenge hints."""
    pass


@cmd_hint_group.command("list")
@click.option("--id", "-i", "challenge_id", type=int, default=None, help="Challenge ID.")
@click.pass_context
def cmd_hint_list(ctx, challenge_id):
    """List hints for a challenge."""
    import asyncio

    from ctfshitcli.hint_manager import HintManager
    from ctfshitcli.i18n import t

    config = cli_context.load_config(ctx.obj)
    cid = challenge_id
    if cid is None:
        meta = detect_challenge_context()
        if meta and meta.get("id"):
            if not portable_event_matches(meta, config.ctf_url):
                render_error(t("challenge.id_required_title"), t("challenge.restored_event_id_required"))
                sys.exit(1)
            cid = int(meta["id"])
        else:
            render_error("ID Required", "Provide --id or run inside a challenge directory.")
            sys.exit(1)

    async def _run():
        async with cli_context.make_client(config) as api:
            hm = HintManager(api)
            await hm.list_hints(cid)

    sys.exit(asyncio.run(_run()))


@cmd_hint_group.command("unlock")
@click.option("--id", "-i", "hint_id", type=int, required=True, help="Hint ID to unlock.")
@click.option("--yes", "-y", is_flag=True, help="Skip confirmation prompt.")
@click.pass_context
def cmd_hint_unlock(ctx, hint_id, yes):
    """Unlock a specific hint."""
    import asyncio

    from ctfshitcli.hint_manager import HintManager

    config = cli_context.load_config(ctx.obj)

    async def _run():
        async with cli_context.make_client(config) as api:
            hm = HintManager(api)
            await hm.unlock_hint(hint_id, confirmed=yes)

    sys.exit(asyncio.run(_run()))
