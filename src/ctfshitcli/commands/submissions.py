"""Flag submission and local submission history CLI commands."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from ctfshitcli import cli_context
from ctfshitcli.exceptions import APIError
from ctfshitcli.submission_outcomes import EXIT_API_ERROR, EXIT_NOT_ACCEPTED
from ctfshitcli.ui_renderer import (
    _safe_markup_text,
    console,
    render_error,
    render_info,
    render_warning,
)
from ctfshitcli.workspace_manager import find_workspace_root


@click.command("submit")
@click.argument("flag")
@click.option(
    "--id",
    "-i",
    "challenge_id",
    type=int,
    default=None,
    help="Challenge ID (auto-detected from .challenge.json if omitted).",
)
@click.pass_context
def cmd_submit(ctx, flag, challenge_id):
    """
    Submit a flag for a challenge.

    Auto-detects challenge ID from .challenge.json when run inside a
    directory created with 'ctf add'.

    \b
    Examples:
      ctf submit 'flag{xss_pwned}'       # Auto-detect ID
      ctf submit 'flag{...}' --id 42     # Explicit ID
    """
    import asyncio

    from ctfshitcli.config_manager import resolve_config, resolve_event_url
    from ctfshitcli.flag_submitter import FlagSubmitter
    from ctfshitcli.i18n import t
    from ctfshitcli.security import parse_http_origin
    from ctfshitcli.services.submissions import (
        format_flag,
        resolve_submission_target,
        submit_manual_flag,
    )
    from ctfshitcli.workspace_manager import load_workspace_config

    config = cli_context.load_config(ctx.obj)
    cwd = Path.cwd()

    try:
        target = resolve_submission_target(challenge_id, cwd=cwd, event_url=config.ctf_url)
    except ValueError as exc:
        title = "challenge.id_required_title" if challenge_id is None else "submit.invalid_id_title"
        render_error(t(title), str(exc))
        sys.exit(1)

    env_path = (ctx.obj or {}).get("env")
    workspace = find_workspace_root(cwd) if env_path else None

    def workspace_event_matches() -> bool:
        try:
            if find_workspace_root(cwd) != workspace:
                return False
            settings = load_workspace_config(workspace)
            workspace_url = settings["ctf_url"] if "ctf_url" in settings else resolve_event_url(env_path=cwd / ".env")
            return workspace_url is not None and parse_http_origin(
                workspace_url, allow_userinfo=True
            ) == parse_http_origin(
                config.ctf_url, allow_userinfo=True
            )
        except (OSError, ValueError):
            return False

    event_matches = workspace_event_matches() if workspace is not None else True
    if not event_matches and target.auto_detected:
        render_error(t("submit.explicit_id_title"), t("submit.explicit_id_event_mismatch"))
        sys.exit(EXIT_NOT_ACCEPTED)
    detached_without_binding = False
    if env_path and workspace is None and not target.event_binding[0]:
        try:
            same_default_file = Path(env_path).resolve() == Path(".env").resolve()
            detached_without_binding = not same_default_file or (
                parse_http_origin(resolve_config().ctf_url, allow_userinfo=True)
                != parse_http_origin(config.ctf_url, allow_userinfo=True)
            )
        except (OSError, ValueError):
            detached_without_binding = True
    allow_local_persistence = event_matches and not detached_without_binding

    if target.auto_detected:
        console.print(
            f"[dim]Auto-detected [cyan]#{target.challenge_id}[/cyan] "
            f"({_safe_markup_text(target.detected_name or '?')}) from .challenge.json[/dim]"
        )

    if target.mismatch_warning:
        render_warning(t("submit.local_challenge_title"), target.mismatch_warning)
    elif target.local_dir_matches and detached_without_binding:
        render_warning(t("submit.local_event_title"), t("submit.local_event_unverified"))
    elif target.local_dir_matches and not event_matches:
        render_warning(t("submit.local_event_title"), t("submit.local_event_mismatch"))

    formatted_flag, auto_formatted = format_flag(flag, config.flag_format)
    if auto_formatted:
        console.print(f"[dim]Auto-formatted flag: [cyan]{_safe_markup_text(formatted_flag)}[/cyan][/dim]")

    async def _run() -> int:
        from rich.status import Status

        async with cli_context.make_client(config) as api:
            submitter = FlagSubmitter(api)
            status_ctx = Status(f"[cyan]Submitting flag for #{target.challenge_id}…[/cyan]", console=console)
            status_ctx.__enter__()
            status_closed = False

            def _on_remote_result(sub) -> None:
                nonlocal status_closed
                if not status_closed:
                    status_ctx.__exit__(None, None, None)
                    status_closed = True
                submitter.display_single_result(sub)

            try:
                result = await submit_manual_flag(
                    api,
                    flag,
                    challenge_id=target.challenge_id,
                    cwd=cwd,
                    flag_format=config.flag_format,
                    event_url=config.ctf_url,
                    allow_local_persistence=allow_local_persistence,
                    require_local_match=target.auto_detected,
                    expected_event_binding=target.event_binding,
                    recheck_local_event=workspace_event_matches if workspace is not None else None,
                    on_remote_result=_on_remote_result,
                )
            except ValueError as exc:
                render_error(t("submit.explicit_id_title"), str(exc))
                return EXIT_NOT_ACCEPTED
            finally:
                if not status_closed:
                    status_ctx.__exit__(None, None, None)
                    status_closed = True

        for warn in result.local_warnings:
            if "attempts.json" in warn:
                render_warning("History Warning", warn)
            else:
                render_warning("Metadata Warning", warn)

        if result.mismatch_warning and result.mismatch_warning != target.mismatch_warning:
            render_warning(t("submit.local_challenge_title"), result.mismatch_warning)

        if result.local_metadata_persisted:
            console.print("[dim green]  ↳ .challenge.json marked solved[/dim green]")

        return result.exit_code

    sys.exit(asyncio.run(_run()))


@click.command("bulk")
@click.argument("csv_file", type=click.Path(exists=True, path_type=Path))
@click.option("--details", "-d", is_flag=True, help="Show per-flag results.")
@click.option("--no-jitter", is_flag=True, help="Disable random delays between submissions.")
@click.pass_context
def cmd_bulk(ctx, csv_file, details, no_jitter):
    """
    Bulk-submit flags from a CSV file.

    \b
    CSV format:
      challenge_id,flag
      1,flag{first_challenge}
      5,flag{web_100}

    \b
    Example:
      ctf bulk flags.csv --details
    """
    import asyncio

    from ctfshitcli.flag_submitter import FlagSubmitter
    from ctfshitcli.services.submissions import submit_bulk_flags_workflow

    config = cli_context.load_config(ctx.obj)

    async def _run() -> int:
        async with cli_context.make_client(config) as api:
            submitter = FlagSubmitter(api)
            try:
                workflow_res = await submit_bulk_flags_workflow(
                    api,
                    csv_file_path=csv_file,
                    jitter=not no_jitter,
                )
                submitter.display_bulk_results(
                    list(workflow_res.results),
                    workflow_res.summary,
                    show_details=details,
                )
                return workflow_res.exit_code
            except (FileNotFoundError, ValueError, OSError) as exc:
                render_error("Setup Failed", str(exc))
                return EXIT_NOT_ACCEPTED
            except APIError as exc:
                render_error("Bulk Submission Failed", str(exc))
                return EXIT_API_ERROR

    sys.exit(asyncio.run(_run()))


@click.command("submissions")
@click.option("--id", "-i", "challenge_id", type=int, default=None, help="Challenge ID.")
@click.pass_context
def cmd_submissions(ctx, challenge_id):
    """View local submission history for a challenge."""
    from ctfshitcli.services.submissions import lookup_submission_history
    from ctfshitcli.submission_history import render_submission_history

    root = find_workspace_root()
    if not root:
        render_error("No Workspace", "Run 'ctf init' first.")
        sys.exit(1)

    try:
        lookup_res = lookup_submission_history(
            workspace_root=root,
            challenge_id=challenge_id,
            cwd=Path.cwd(),
        )
    except ValueError as exc:
        title = "ID Required" if challenge_id is None else "Invalid Challenge ID"
        render_error(title, str(exc))
        sys.exit(1)

    if lookup_res.status == "error":
        render_error("Submission History Error", lookup_res.error or "Could not read attempts.json.")
        sys.exit(1)
    if lookup_res.status == "missing":
        render_info("No Submissions", f"No local submissions found for challenge #{lookup_res.challenge_id}.")
        sys.exit(0)

    render_submission_history(list(lookup_res.attempts), lookup_res.challenge_id)
    sys.exit(0)
