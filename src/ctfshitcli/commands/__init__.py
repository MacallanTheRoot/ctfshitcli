"""Central Click command registration for the ctfshitcli CLI."""

from __future__ import annotations

from typing import Set, Tuple

import click

from ctfshitcli.commands.ai import cmd_ai_group
from ctfshitcli.commands.challenges import cmd_categories, cmd_list, cmd_pull, cmd_scrape
from ctfshitcli.commands.completion import cmd_completion
from ctfshitcli.commands.config import cmd_config, cmd_set
from ctfshitcli.commands.doctor import cmd_doctor
from ctfshitcli.commands.export import cmd_export_group
from ctfshitcli.commands.hints import cmd_hint_group
from ctfshitcli.commands.portability import cmd_import_group
from ctfshitcli.commands.profile import cmd_profile_group
from ctfshitcli.commands.report import cmd_report
from ctfshitcli.commands.scoreboard import cmd_track
from ctfshitcli.commands.script import cmd_script_group
from ctfshitcli.commands.stats import cmd_stats
from ctfshitcli.commands.status import cmd_status
from ctfshitcli.commands.submissions import cmd_bulk, cmd_submissions, cmd_submit
from ctfshitcli.commands.sync import cmd_sync
from ctfshitcli.commands.watch import cmd_watch
from ctfshitcli.commands.workspace import cmd_add, cmd_init

TOP_LEVEL_COMMANDS: Tuple[click.Command, ...] = (
    cmd_init,
    cmd_add,
    cmd_list,
    cmd_scrape,
    cmd_pull,
    cmd_submit,
    cmd_bulk,
    cmd_track,
    cmd_config,
    cmd_set,
    cmd_categories,
    cmd_hint_group,
    cmd_submissions,
    cmd_export_group,
    cmd_import_group,
    cmd_watch,
    cmd_sync,
    cmd_script_group,
    cmd_ai_group,
    cmd_doctor,
    cmd_status,
    cmd_stats,
    cmd_report,
    cmd_profile_group,
    cmd_completion,
)


def register_commands(root_cli: click.Group) -> None:
    """Register all top-level CLI commands and subgroups exactly once on root_cli."""
    seen_names: Set[str] = set()
    for command in TOP_LEVEL_COMMANDS:
        name = command.name
        if not name:
            raise ValueError(f"CLI command {command!r} is missing a registered name.")
        if name in root_cli.commands or name in seen_names:
            raise ValueError(f"Duplicate CLI command registration attempted for {name!r}.")
        seen_names.add(name)

    for command in TOP_LEVEL_COMMANDS:
        root_cli.add_command(command)
