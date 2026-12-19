"""Challenge listing, attachment downloading, and category summary CLI commands."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import click
from rich.markup import escape

from ctfshitcli import cli_context
from ctfshitcli.exceptions import APIError
from ctfshitcli.i18n import t
from ctfshitcli.security import redact_text
from ctfshitcli.services.challenges import (
    build_download_policies,
    list_challenges_offline,
    list_challenges_online,
    pull_all_challenges,
    pull_single_challenge,
    resolve_pull_challenge_id,
    summarize_categories,
    validate_offline_search_query,
)
from ctfshitcli.terminal_theme import glyphs_for_console
from ctfshitcli.ui_renderer import (
    _safe_markup_text,
    console,
    render_challenges_by_category,
    render_challenges_table,
    render_error,
    render_info,
    render_warning,
)
from ctfshitcli.workspace_manager import find_workspace_root


def _format_offline_filter_desc(
    category: Optional[str],
    search: Optional[str],
    solved_filter: Optional[str],
) -> str:
    parts = []
    if category:
        parts.append(t("offline.filter_category", category=category))
    if search:
        parts.append(t("offline.filter_search", search=repr(search)))
    if solved_filter:
        parts.append(t("offline.filter_state", state=solved_filter))
    return (" " + " ".join(parts)) if parts else ""


def _format_localized_cache_notes(result) -> str:
    meta = getattr(result, "cache_meta", None)
    if meta is not None:
        notes = []
        if meta.last_sync_at:
            notes.append(t("offline.cache_note.synced", timestamp=meta.last_sync_at))
        if meta.is_stale:
            notes.append(t("offline.cache_note.stale"))
        if meta.is_legacy:
            notes.append(t("offline.cache_note.legacy"))
        elif not meta.event_origin:
            notes.append(t("offline.cache_note.unverified_origin"))
        if meta.team_state == "unavailable":
            notes.append(t("offline.cache_note.team_unavailable"))
        elif meta.team_state == "retained_stale":
            notes.append(t("offline.cache_note.team_retained"))
    else:
        notes = list(getattr(result, "cache_notes", ()))
    if not notes:
        return ""
    sep = f" {glyphs_for_console(console).bullet} "
    return t("offline.cache_prefix", notes=_safe_markup_text(sep.join(notes)))


@click.command("list")
@click.option("--category", "-c", default=None, help="Filter by category.")
@click.option("--search", "-s", default=None, help="Case-insensitive literal name search (requires --offline).")
@click.option("--solved", "solved_only", is_flag=True, help="Show only solved challenges (requires --offline).")
@click.option("--unsolved", "unsolved_only", is_flag=True, help="Show only unsolved challenges (requires --offline).")
@click.option("--flat", "-f", is_flag=True, help="Flat table (no category grouping).")
@click.option("--no-cache", is_flag=True, help="Force fresh fetch.")
@click.option("--offline", is_flag=True, help="Read from local offline cache.")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON output (requires --offline).")
@click.option("--profile", default=None, help="Use a registered local profile workspace (requires --offline).")
@click.option(
    "--interactive",
    "-i",
    is_flag=True,
    help="Browse cached challenges interactively (local read-only; requires --offline).",
)
@click.pass_context
def cmd_list(
    ctx,
    category,
    search,
    solved_only,
    unsolved_only,
    flat,
    no_cache,
    offline,
    as_json,
    profile,
    interactive,
):
    """
    List challenges, grouped by category.

    \b
    Examples:
      ctf list                  # All challenges
      ctf list --category web   # Web only
      ctf list --flat           # Flat table
      ctf list --offline --search sqli --unsolved
      ctf list --offline --interactive
    """
    if solved_only and unsolved_only:
        raise click.UsageError("--solved and --unsolved cannot be used together.", ctx=ctx)
    if not offline and (search is not None or solved_only or unsolved_only):
        raise click.UsageError("--search, --solved, and --unsolved require --offline.", ctx=ctx)
    if as_json and not offline:
        raise click.UsageError("--json is only supported with --offline.", ctx=ctx)
    if profile is not None and not offline:
        raise click.UsageError("--profile on 'list' is only supported with --offline.", ctx=ctx)
    if interactive and not offline:
        raise click.UsageError("--interactive requires --offline.", ctx=ctx)
    if interactive and as_json:
        raise click.UsageError("--interactive and --json cannot be used together.", ctx=ctx)

    solved_filter = "solved" if solved_only else ("unsolved" if unsolved_only else None)
    clean_search: Optional[str] = None
    if search is not None:
        try:
            clean_search = validate_offline_search_query(search)
        except ValueError as exc:
            raise click.UsageError(str(exc), ctx=ctx) from exc

    if offline:
        from ctfshitcli.models import OfflineChallengeListResult

        profile_default_flat = False
        if profile is not None:
            from ctfshitcli.services.profiles import resolve_profile_entry

            try:
                root, prof_entry = resolve_profile_entry(profile)
                profile_default_flat = prof_entry.default_flat
            except (KeyError, FileNotFoundError, ValueError, OSError) as exc:
                if as_json:
                    from ctfshitcli.output_json import emit_json_document, serialize_offline_list_report

                    err_res = OfflineChallengeListResult(
                        status="error",
                        category=category,
                        search=clean_search,
                        solved_filter=solved_filter,
                        cache_status="unavailable",
                        error=str(exc),
                    )
                    emit_json_document(
                        serialize_offline_list_report(
                            err_res,
                            workspace_root=None,
                            category=category,
                            search=clean_search,
                            solved_filter=solved_filter,
                        )
                    )
                    sys.exit(1)
                render_error(t("offline.profile_error_title"), str(exc))
                sys.exit(1)
        else:
            root = find_workspace_root()
        if not root:
            if as_json:
                from ctfshitcli.output_json import emit_json_document, serialize_offline_list_report

                err_res = OfflineChallengeListResult(
                    status="missing",
                    category=category,
                    search=clean_search,
                    solved_filter=solved_filter,
                    cache_status="missing",
                    error="No CTF workspace found. Run 'ctf init <url>' and 'ctf sync --offline' first.",
                )
                emit_json_document(
                    serialize_offline_list_report(
                        err_res,
                        workspace_root=None,
                        category=category,
                        search=clean_search,
                        solved_filter=solved_filter,
                    )
                )
                sys.exit(1)
            render_error(t("offline.no_cache_title"), t("offline.no_cache_detail"))
            sys.exit(1)

        try:
            expected_origin = cli_context.resolve_offline_expected_origin(
                ctx.obj,
                root,
                cwd=root if profile is not None else None,
            )
        except (FileNotFoundError, ValueError, OSError) as exc:
            if as_json:
                from ctfshitcli.output_json import emit_json_document, serialize_offline_list_report

                err_res = OfflineChallengeListResult(
                    status="error",
                    category=category,
                    search=clean_search,
                    solved_filter=solved_filter,
                    cache_status="unavailable",
                    error=str(exc),
                )
                emit_json_document(
                    serialize_offline_list_report(
                        err_res,
                        workspace_root=root,
                        category=category,
                        search=clean_search,
                        solved_filter=solved_filter,
                    )
                )
                sys.exit(1)
            render_error(t("offline.config_error_title"), str(exc))
            sys.exit(1)

        result = list_challenges_offline(
            workspace_root=root,
            expected_origin=expected_origin,
            category=category,
            search=clean_search,
            solved_filter=solved_filter,
        )

        if as_json:
            from ctfshitcli.output_json import emit_json_document, serialize_offline_list_report

            try:
                emit_json_document(
                    serialize_offline_list_report(
                        result,
                        workspace_root=root,
                        category=category,
                        search=clean_search,
                        solved_filter=solved_filter,
                    )
                )
            except ValueError as exc:
                err_res = OfflineChallengeListResult(
                    status="error",
                    cache_meta=None,
                    category=category,
                    search=clean_search,
                    solved_filter=solved_filter,
                    dataset_total_count=result.dataset_total_count,
                    cache_status=result.cache_status,
                    error=str(exc),
                )
                try:
                    emit_json_document(
                        serialize_offline_list_report(
                            err_res,
                            workspace_root=root,
                            category=category,
                            search=clean_search,
                            solved_filter=solved_filter,
                        )
                    )
                except ValueError:
                    minimal_err = OfflineChallengeListResult(
                        status="error",
                        cache_meta=None,
                        category=None,
                        search=None,
                        solved_filter=solved_filter,
                        dataset_total_count=result.dataset_total_count,
                        cache_status=result.cache_status,
                        error="JSON output exceeds maximum size limit.",
                    )
                    emit_json_document(
                        serialize_offline_list_report(
                            minimal_err,
                            workspace_root=None,
                            category=None,
                            search=None,
                            solved_filter=solved_filter,
                        )
                    )
                sys.exit(1)
            sys.exit(1 if result.status in ("missing", "error") else 0)
        filter_desc = redact_text(_format_offline_filter_desc(category, clean_search, solved_filter)).strip()
        if result.status == "missing":
            render_error(t("offline.no_cache_title"), t("offline.no_cache_detail"))
            sys.exit(1)
        if result.status == "error":
            render_error(
                t("offline.error_title"),
                result.error or t("offline.error_default"),
            )
            sys.exit(1)
        if interactive:
            from ctfshitcli.services.browser import is_interactive_terminal, run_interactive_browser

            if not is_interactive_terminal():
                render_error(t("browse.non_tty_title"), t("browse.non_tty_detail"))
                sys.exit(1)
        if result.status == "empty_snapshot":
            msg = (
                t("offline.no_challenges_empty_snapshot", filter_desc=filter_desc)
                if filter_desc
                else t("offline.no_challenges_empty_snapshot_plain")
            )
            render_info(t("offline.no_challenges_title"), msg)
            sys.exit(0)
        if result.status == "empty_filtered":
            msg = (
                t("offline.no_challenges_filtered", filter_desc=filter_desc)
                if filter_desc
                else t("offline.no_challenges_filtered_plain")
            )
            render_info(t("offline.no_challenges_title"), msg)
            sys.exit(0)

        if interactive:
            from ctfshitcli.services.browser import run_interactive_browser

            sys.exit(run_interactive_browser(result, workspace_root=root))

        challenges = list(result.challenges)
        if flat or profile_default_flat:
            render_challenges_table(challenges)
        else:
            render_challenges_by_category(challenges)

        if (clean_search is not None or solved_filter is not None) and result.dataset_total_count is not None:
            console.print(
                "[dim]  "
                + t(
                    "offline.footer_filtered",
                    matched=len(challenges),
                    dataset_total=result.dataset_total_count,
                    solved=result.solved_count,
                    earned=result.earned_points,
                    total=result.total_points,
                )
                + "[/dim]"
            )
        else:
            console.print(
                "[dim]  "
                + t(
                    "offline.footer_all",
                    solved=result.solved_count,
                    count=len(challenges),
                    earned=result.earned_points,
                    total=result.total_points,
                )
                + "[/dim]"
            )

        cache_note_line = _format_localized_cache_notes(result)
        if cache_note_line:
            console.print(f"[dim]  {cache_note_line}[/dim]\n")
        else:
            console.print()
        sys.exit(0)

    config = cli_context.load_config(ctx.obj)

    import asyncio

    async def _run() -> int:
        from rich.status import Status

        async with cli_context.make_client(config) as api:
            with Status("[cyan]Fetching challenges…[/cyan]", console=console):
                try:
                    result = await list_challenges_online(api, category=category)
                except APIError as exc:
                    render_error("Fetch Failed", str(exc))
                    return 1

        challenges = list(result.challenges)
        if not challenges:
            render_info(
                "No Challenges Found",
                f"No challenges{f' in [{category}]' if category else ''}.",
            )
            return 0

        if flat:
            render_challenges_table(challenges)
        else:
            render_challenges_by_category(challenges)

        console.print(
            f"[dim]  {result.solved_count}/{len(challenges)} solved · "
            f"{result.earned_points}/{result.total_points} pts[/dim]\n"
        )
        return 0

    sys.exit(asyncio.run(_run()))


@click.command("scrape", hidden=True)
@click.option("--category", default=None)
@click.option("--no-files", is_flag=True)
@click.pass_context
def cmd_scrape(ctx, category, no_files):
    """[Deprecated] Use 'list' instead."""
    render_warning("Deprecated", "'scrape' has been renamed to 'list'.")
    ctx.invoke(cmd_list, category=category, flat=no_files, no_cache=False)


@click.command("pull")
@click.option(
    "--id",
    "-i",
    "challenge_id",
    type=int,
    default=None,
    help="Challenge ID (auto-detected from .challenge.json if omitted).",
)
@click.option(
    "--out",
    "-o",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="Output directory (default: cwd). Ignored when --all is used.",
)
@click.option("--overwrite", "-f", is_flag=True, help="Re-download already-existing files.")
@click.option(
    "--all",
    "-a",
    "pull_all",
    is_flag=True,
    help="Sync ALL challenges: scaffold directories and download every attachment.",
)
@click.option("--extract", "-e", is_flag=True, help="Extract downloaded archives.")
@click.option("--delete-archive", is_flag=True, help="Delete archives after extraction.")
@click.option(
    "--max-file-mb",
    type=click.IntRange(1, 4096),
    default=256,
    show_default=True,
    help="Maximum size per downloaded file in MiB.",
)
@click.option(
    "--max-total-mb",
    type=click.IntRange(1, 16384),
    default=1024,
    show_default=True,
    help="Maximum aggregate download budget in MiB.",
)
@click.option(
    "--max-extract-mb",
    type=click.IntRange(1, 8192),
    default=256,
    show_default=True,
    help="Maximum total extracted archive size in MiB.",
)
@click.pass_context
def cmd_pull(
    ctx,
    challenge_id,
    out,
    overwrite,
    pull_all,
    extract,
    delete_archive,
    max_file_mb,
    max_total_mb,
    max_extract_mb,
):
    """
    Download challenge file attachments.

    \b
    Single-challenge mode (default):
      Auto-detects challenge ID from .challenge.json in cwd.
      Pass --id to override.

    \b
    Bulk sync mode (--all):
      Fetches every visible challenge from CTFd, creates the category/name
      directory structure, generates README + solve.py templates, and
      downloads all attached files — all in one shot.

    \b
    Examples:
      ctf pull                        # Auto-detect from .challenge.json
      ctf pull --id 42                # Explicit single challenge
      ctf pull --all                  # Full workspace sync
      ctf pull --all --overwrite      # Force re-download of existing files
    """
    try:
        download_limits, shared_budget, archive_limits = build_download_policies(
            max_file_mb=max_file_mb,
            max_total_mb=max_total_mb,
            max_extract_mb=max_extract_mb,
        )
    except ValueError as exc:
        raise click.UsageError(str(exc), ctx=ctx) from exc

    config = cli_context.load_config(ctx.obj)

    import asyncio

    # ── BULK SYNC MODE ────────────────────────────────────────────────────────
    if pull_all:
        async def _run_all() -> int:
            from rich.panel import Panel
            from rich.progress import (
                BarColumn,
                MofNCompleteColumn,
                Progress,
                SpinnerColumn,
                TextColumn,
            )
            from rich.status import Status

            workspace_root = find_workspace_root()
            if workspace_root is None:
                render_error(
                    "No Workspace Found",
                    "Run 'ctf init <url>' first, then re-run 'ctf pull --all'.",
                )
                return 1

            async with cli_context.make_client(config) as api:
                status_ctx: Optional[Status] = Status("[cyan]Fetching challenge list…[/cyan]", console=console)
                status_ctx.__enter__()
                progress_ctx: Optional[Progress] = None
                task_id: Optional[object] = None

                def _on_fetch_complete(total: int) -> None:
                    nonlocal status_ctx, progress_ctx, task_id
                    if status_ctx is not None:
                        status_ctx.__exit__(None, None, None)
                        status_ctx = None
                    if total == 0:
                        return
                    console.print(
                        f"\n[bold cyan]⚡ Syncing [white]{total}[/white] challenges "
                        f"→ [white]{workspace_root}[/white][/bold cyan]\n"
                    )
                    progress_ctx = Progress(
                        SpinnerColumn(style="cyan"),
                        TextColumn("[bold cyan]{task.description}", justify="left"),
                        BarColumn(bar_width=28, style="cyan", complete_style="green"),
                        MofNCompleteColumn(),
                        console=console,
                        transient=False,
                    )
                    progress_ctx.__enter__()
                    task_id = progress_ctx.add_task("Starting…", total=total)

                def _on_challenge_start(cat_slug: str, ch_slug: str) -> None:
                    if progress_ctx is not None and task_id is not None:
                        progress_ctx.update(
                            task_id,  # type: ignore[arg-type]
                            description=(
                                f"[magenta]{cat_slug}[/magenta]"
                                f"[dim]/[/dim][white]{ch_slug}[/white]"
                            ),
                        )

                def _on_challenge_done() -> None:
                    if progress_ctx is not None and task_id is not None:
                        progress_ctx.advance(task_id)  # type: ignore[arg-type]

                def _on_warning(msg: str) -> None:
                    console.print(f"  [yellow]⚠ {escape(msg)}[/yellow]")

                def _on_error(ch_id: object, ch_name: str, err: str) -> None:
                    console.print(
                        f"  [red]✗ #{ch_id} {escape(repr(ch_name))}: {escape(err)}[/red]"
                    )

                try:
                    result = await pull_all_challenges(
                        api,
                        workspace_root=workspace_root,
                        overwrite=overwrite,
                        extract=extract,
                        delete_archive=delete_archive,
                        download_limits=download_limits,
                        budget=shared_budget,
                        archive_limits=archive_limits,
                        on_fetch_complete=_on_fetch_complete,
                        on_challenge_start=_on_challenge_start,
                        on_challenge_done=_on_challenge_done,
                        on_warning=_on_warning,
                        on_error=_on_error,
                    )
                    if progress_ctx is not None and task_id is not None:
                        progress_ctx.update(task_id, description="[green]Done[/green]")  # type: ignore[arg-type]
                except APIError as exc:
                    if status_ctx is not None:
                        status_ctx.__exit__(None, None, None)
                        status_ctx = None
                    render_error("Fetch Failed", str(exc))
                    return 1
                finally:
                    if progress_ctx is not None:
                        progress_ctx.__exit__(None, None, None)
                    if status_ctx is not None:
                        status_ctx.__exit__(None, None, None)

                if result.total_challenges == 0:
                    render_info("No Challenges", "The server returned no visible challenges.")
                    return 0

                console.print()
                budget_line = ""
                if result.budget_exhausted:
                    budget_line = (
                        f"\n[yellow]⚠ Budget limit:[/yellow]   "
                        f"{escape(str(result.budget_exhaustion_reason))}"
                    )
                console.print(
                    Panel(
                        f"[bold]Challenges total:[/bold]    {result.total_challenges}\n"
                        f"[green]✔ Scaffolded:[/green]        {result.scaffolded_count}\n"
                        f"[cyan]📥 Files downloaded:[/cyan]  {result.challenges_with_files} challenge(s) had files\n"
                        f"[red]✗ Errors:[/red]            {len(result.failures)}{budget_line}",
                        title="[bold cyan]⚡  Pull All — Complete[/bold cyan]",
                        border_style="cyan",
                        expand=False,
                        padding=(1, 2),
                    )
                )

                if result.failures:
                    console.print("\n[dim red]Failed challenges:[/dim red]")
                    for failure in result.failures:
                        safe_id = _safe_markup_text(failure.challenge_id)
                        safe_name = _safe_markup_text(redact_text(str(failure.challenge_name)))
                        safe_error = _safe_markup_text(redact_text(str(failure.error)))
                        console.print(
                            f"  [red]#{safe_id}[/red] [white]{safe_name}[/white] "
                            f"[dim]— {safe_error}[/dim]"
                        )

                return 0 if result.succeeded else 1

        sys.exit(asyncio.run(_run_all()))

    # ── SINGLE CHALLENGE MODE ─────────────────────────────────────────────────
    try:
        cid, detected_name = resolve_pull_challenge_id(challenge_id, event_url=config.ctf_url)
    except ValueError as exc:
        render_error(t("challenge.id_required_title"), str(exc))
        sys.exit(1)

    if detected_name is not None:
        safe_detected_name = _safe_markup_text(redact_text(str(detected_name)))
        console.print(
            f"[dim]Auto-detected challenge [cyan]#{cid}[/cyan] "
            f"({safe_detected_name}) from .challenge.json[/dim]"
        )

    dest = out or Path.cwd()

    async def _run() -> int:
        from ctfshitcli.ui_renderer import render_download_summary

        async with cli_context.make_client(config) as api:
            try:
                result = await pull_single_challenge(
                    api,
                    challenge_id=cid,
                    dest_dir=dest,
                    overwrite=overwrite,
                    show_progress=True,
                    extract=extract,
                    delete_archive=delete_archive,
                    download_limits=download_limits,
                    budget=shared_budget,
                    archive_limits=archive_limits,
                    auto_detected_name=detected_name,
                )
            except APIError as exc:
                render_error("Download Failed", str(exc))
                return 1

        if result.no_files_message is not None:
            render_info("No Files", result.no_files_message)
            return 0

        render_download_summary(
            list(result.downloaded_files),
            list(result.failed_files),
            dest,
        )
        return 0

    sys.exit(asyncio.run(_run()))


@click.command("categories")
@click.pass_context
def cmd_categories(ctx):
    """List all challenge categories with solve statistics."""
    import asyncio

    config = cli_context.load_config(ctx.obj)

    async def _run() -> int:
        from rich.status import Status
        from rich.table import Table as RTable

        async with cli_context.make_client(config) as api:
            with Status("[cyan]Fetching…[/cyan]", console=console):
                try:
                    summary = await summarize_categories(api)
                except APIError as exc:
                    render_error("Fetch Failed", str(exc))
                    return 1

        table = RTable(
            title="[bold cyan]📂 Categories[/bold cyan]",
            border_style="bright_black",
            header_style="bold cyan",
        )
        table.add_column("Category", style="bold magenta", width=20)
        table.add_column("Total", width=7, justify="right")
        table.add_column("Solved", style="green", width=7, justify="right")
        table.add_column("Remaining", style="red", width=10, justify="right")
        table.add_column("Points", style="yellow", width=10, justify="right")

        for row in summary.rows:
            table.add_row(
                _safe_markup_text(row.category),
                str(row.total),
                str(row.solved),
                str(row.remaining),
                str(row.points),
            )
        console.print(table)
        return 0

    sys.exit(asyncio.run(_run()))
