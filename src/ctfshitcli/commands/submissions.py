"""Flag submission and local submission history CLI commands."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import click

from ctfshitcli import cli_context
from ctfshitcli.api_client import APIError
from ctfshitcli.flag_submitter import FlagSubmitter
from ctfshitcli.submission_history import (
    find_attempts_result_for_challenge,
    render_submission_history,
)
from ctfshitcli.submission_outcomes import (
    EXIT_API_ERROR,
    EXIT_NOT_ACCEPTED,
    SubmissionOutcome,
    bulk_exit_code,
    submit_exit_code,
)
from ctfshitcli.ui_renderer import (
    _safe_markup_text,
    console,
    render_error,
    render_info,
    render_warning,
)
from ctfshitcli.workspace_manager import detect_challenge_context, find_workspace_root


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
    config = cli_context.load_config(ctx.obj)

    cwd_meta = detect_challenge_context(Path.cwd())
    cwd_meta_id = cwd_meta.get("id") if isinstance(cwd_meta, dict) else None
    valid_cwd_id = (
        cwd_meta_id
        if isinstance(cwd_meta_id, int) and not isinstance(cwd_meta_id, bool) and cwd_meta_id > 0
        else None
    )

    cid = challenge_id
    if cid is None:
        if valid_cwd_id is not None:
            cid = valid_cwd_id
            console.print(
                f"[dim]Auto-detected [cyan]#{cid}[/cyan] "
                f"({_safe_markup_text((cwd_meta or {}).get('name', '?'))}) from .challenge.json[/dim]"
            )
        else:
            render_error(
                "Challenge ID Required",
                "Provide --id or run inside a challenge directory.",
            )
            sys.exit(1)
    elif isinstance(cid, bool) or cid <= 0:
        render_error(
            "Invalid Challenge ID",
            f"Challenge ID must be a positive integer, got {cid!r}.",
        )
        sys.exit(1)

    local_dir_matches = valid_cwd_id is not None and valid_cwd_id == cid
    if cwd_meta is not None and not local_dir_matches:
        render_warning(
            "Local Challenge Mismatch",
            f"Current directory belongs to challenge #{valid_cwd_id if valid_cwd_id is not None else '?'}, "
            f"not #{cid}. Local history and metadata in {Path.cwd()} will not be modified.",
        )

    fmt = config.flag_format
    if fmt and "{}" in fmt:
        prefix = fmt.split("{")[0]
        if not flag.startswith(prefix):
            flag = fmt.format(flag)
            console.print(f"[dim]Auto-formatted flag: [cyan]{_safe_markup_text(flag)}[/cyan][/dim]")

    async def _run():
        from rich.status import Status

        async with cli_context.make_client(config) as api:
            submitter = FlagSubmitter(api)
            with Status(f"[cyan]Submitting flag for #{cid}…[/cyan]", console=console):
                result = await submitter.submit_single_flag(cid, flag)
        submitter.display_single_result(result)

        if local_dir_matches:
            from ctfshitcli.submission_history import log_attempt

            persisted_hist = log_attempt(
                challenge_dir=Path.cwd(),
                challenge_id=cid,
                challenge_name=result.challenge_name,
                flag=flag,
                result=result.outcome.value,
                message=result.message or result.error or "",
                source="submit",
            )
            result.local_history_persisted = persisted_hist
            if not persisted_hist:
                render_warning(
                    "History Warning",
                    "Could not persist submission attempt to attempts.json.",
                )

            if result.outcome in (SubmissionOutcome.CORRECT, SubmissionOutcome.ALREADY_SOLVED):
                from ctfshitcli.workspace_manager import update_challenge_meta

                try:
                    if result.outcome == SubmissionOutcome.CORRECT:
                        updated = update_challenge_meta(solved=True, flag=flag)
                    else:
                        updated = update_challenge_meta(solved=True)
                    result.local_metadata_persisted = updated
                    if updated:
                        console.print("[dim green]  ↳ .challenge.json marked solved[/dim green]")
                    else:
                        render_warning(
                            "Metadata Warning",
                            "Could not update .challenge.json: file not found.",
                        )
                except (ValueError, OSError) as e:
                    result.local_metadata_persisted = False
                    render_warning("Metadata Warning", f"Could not update .challenge.json: {e}")

        return submit_exit_code(result.outcome)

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
    config = cli_context.load_config(ctx.obj)

    async def _run():
        async with cli_context.make_client(config) as api:
            submitter = FlagSubmitter(api)
            try:
                results, summary = await submitter.submit_bulk_flags(
                    csv_file_path=csv_file, jitter=not no_jitter
                )
                submitter.display_bulk_results(results, summary, show_details=details)
                return bulk_exit_code(summary)
            except (FileNotFoundError, ValueError, OSError) as e:
                render_error("Setup Failed", str(e))
                return EXIT_NOT_ACCEPTED
            except APIError as e:
                render_error("Bulk Submission Failed", str(e))
                return EXIT_API_ERROR

    sys.exit(asyncio.run(_run()))


@click.command("submissions")
@click.option("--id", "-i", "challenge_id", type=int, default=None, help="Challenge ID.")
@click.pass_context
def cmd_submissions(ctx, challenge_id):
    """View local submission history for a challenge."""
    root = find_workspace_root()
    if not root:
        render_error("No Workspace", "Run 'ctf init' first.")
        sys.exit(1)

    cwd_meta = detect_challenge_context(Path.cwd())
    cwd_meta_id = cwd_meta.get("id") if isinstance(cwd_meta, dict) else None
    valid_cwd_id = (
        cwd_meta_id
        if isinstance(cwd_meta_id, int) and not isinstance(cwd_meta_id, bool) and cwd_meta_id > 0
        else None
    )

    cid = challenge_id
    if cid is None:
        if valid_cwd_id is not None:
            cid = valid_cwd_id
        else:
            render_error("ID Required", "Provide --id or run inside a challenge directory.")
            sys.exit(1)
    elif isinstance(cid, bool) or cid <= 0:
        render_error(
            "Invalid Challenge ID",
            f"Challenge ID must be a positive integer, got {cid!r}.",
        )
        sys.exit(1)

    if valid_cwd_id == cid:
        from ctfshitcli.submission_history import load_attempts_result

        load_res = load_attempts_result(Path.cwd())
        res = (Path.cwd(), load_res)
    else:
        res = find_attempts_result_for_challenge(root, cid)
    if res is None:
        render_info("No Submissions", f"No local submissions found for challenge #{cid}.")
        sys.exit(0)

    _, load_res = res
    if load_res.status == "error":
        render_error("Submission History Error", load_res.error or "Could not read attempts.json.")
        sys.exit(1)
    if load_res.status == "missing":
        render_info("No Submissions", f"No local submissions found for challenge #{cid}.")
        sys.exit(0)

    render_submission_history(load_res.attempts, cid)
    sys.exit(0)
