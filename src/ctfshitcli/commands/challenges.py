"""Challenge listing, attachment downloading, and category summary CLI commands."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import click
from rich.markup import escape

from ctfshitcli import cli_context
from ctfshitcli.api_client import APIError
from ctfshitcli.challenge_scraper import ChallengeScraper
from ctfshitcli.offline_cache import OfflineCache, OfflineCacheError, inspect_cache
from ctfshitcli.ui_renderer import (
    _safe_markup_text,
    console,
    render_challenges_by_category,
    render_challenges_table,
    render_error,
    render_info,
    render_warning,
)
from ctfshitcli.workspace_manager import (
    add_challenge,
    detect_challenge_context,
    find_workspace_root,
)


@click.command("list")
@click.option("--category", "-c", default=None, help="Filter by category.")
@click.option("--flat", "-f", is_flag=True, help="Flat table (no category grouping).")
@click.option("--no-cache", is_flag=True, help="Force fresh fetch.")
@click.option("--offline", is_flag=True, help="Read from local offline cache.")
@click.pass_context
def cmd_list(ctx, category, flat, no_cache, offline):
    """
    List challenges, grouped by category.

    \b
    Examples:
      ctf list                  # All challenges
      ctf list --category web   # Web only
      ctf list --flat           # Flat table
    """
    if offline:
        root = find_workspace_root()
        if not root:
            render_error("No Cache", "Run 'ctf sync --offline' first.")
            sys.exit(1)

        try:
            expected_origin = cli_context.resolve_offline_expected_origin(ctx.obj, root)
        except (FileNotFoundError, ValueError) as e:
            render_error("Configuration Error", str(e))
            sys.exit(1)
        inspection = inspect_cache(root, expected_origin=expected_origin)
        if inspection.status == "missing":
            render_error("No Cache", "Run 'ctf sync --offline' first.")
            sys.exit(1)
        if inspection.status == "empty":
            render_info(
                "No Challenges Found",
                f"No challenges{f' in [{category}]' if category else ''} (cached snapshot is empty).",
            )
            sys.exit(0)
        if inspection.status != "ok":
            render_error("Offline Cache Error", inspection.error or f"Cache state: {inspection.status}")
            sys.exit(1)

        try:
            with OfflineCache(root, read_only=True, expected_origin=expected_origin) as cache:
                challenges, cache_meta = cache.get_challenges_with_metadata(category)
        except (OfflineCacheError, OSError) as e:
            render_error("Offline Cache Error", str(e))
            sys.exit(1)

        if not challenges:
            render_info(
                "No Challenges Found",
                f"No challenges{f' in [{category}]' if category else ''}.",
            )
            sys.exit(0)

        if flat:
            render_challenges_table(challenges)
        else:
            render_challenges_by_category(challenges)

        solved = sum(1 for c in challenges if c.get("solved_by_me") is True)
        pts_e = sum((c.get("value") or 0) for c in challenges if c.get("solved_by_me") is True)
        pts_t = sum((c.get("value") or 0) for c in challenges)
        console.print(f"[dim]  {solved}/{len(challenges)} solved · {pts_e}/{pts_t} pts[/dim]")

        meta_notes = []
        if cache_meta.last_sync_at:
            meta_notes.append(f"synced {cache_meta.last_sync_at}")
        if cache_meta.is_stale:
            meta_notes.append("stale")
        if cache_meta.is_legacy:
            meta_notes.append("legacy cache (unverified event provenance)")
        if cache_meta.team_state == "unavailable":
            meta_notes.append("team solves unavailable")
        elif cache_meta.team_state == "retained_stale":
            meta_notes.append("team solves retained/stale")
        if meta_notes:
            console.print(f"[dim]  cache: {_safe_markup_text(' · '.join(meta_notes))}[/dim]\n")
        else:
            console.print()
        sys.exit(0)

    config = cli_context.load_config(ctx.obj)

    async def _run():
        from rich.status import Status

        async with cli_context.make_client(config) as api:
            scraper = ChallengeScraper(api)
            with Status("[cyan]Fetching challenges…[/cyan]", console=console):
                try:
                    challenges = (
                        await scraper.get_challenges_by_category(category, use_cache=not no_cache)
                        if category
                        else await scraper.fetch_challenges(use_cache=not no_cache)
                    )
                except APIError as e:
                    render_error("Fetch Failed", str(e))
                    return 1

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

        solved = sum(1 for c in challenges if c.get("solved_by_me") is True)
        pts_e = sum((c.get("value") or 0) for c in challenges if c.get("solved_by_me") is True)
        pts_t = sum((c.get("value") or 0) for c in challenges)
        console.print(f"[dim]  {solved}/{len(challenges)} solved · {pts_e}/{pts_t} pts[/dim]\n")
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
    if max_file_mb > max_total_mb:
        raise click.UsageError("--max-file-mb cannot exceed --max-total-mb.", ctx=ctx)

    from ctfshitcli.archive_security import ArchiveLimits
    from ctfshitcli.file_downloader import DownloadBudget, DownloadLimits

    download_limits = DownloadLimits(
        max_file_bytes=max_file_mb * 1024 * 1024,
        max_total_bytes=max_total_mb * 1024 * 1024,
    )
    shared_budget = DownloadBudget(download_limits)

    if max_extract_mb != 256:
        extract_total_bytes = max_extract_mb * 1024 * 1024
        extract_file_bytes = (
            min(extract_total_bytes, max(100 * 1024 * 1024, extract_total_bytes))
            if max_extract_mb > 256
            else min(100 * 1024 * 1024, extract_total_bytes)
        )
        archive_limits = ArchiveLimits(
            max_archive_bytes=max(256 * 1024 * 1024, extract_total_bytes),
            max_file_bytes=extract_file_bytes,
            max_total_bytes=extract_total_bytes,
        )
    else:
        archive_limits = ArchiveLimits()

    config = cli_context.load_config(ctx.obj)

    # ── BULK SYNC MODE ────────────────────────────────────────────────────────
    if pull_all:
        async def _run_all():
            from rich.panel import Panel
            from rich.progress import (
                BarColumn,
                MofNCompleteColumn,
                Progress,
                SpinnerColumn,
                TextColumn,
            )

            from ctfshitcli.file_downloader import download_challenge_files

            workspace_root = find_workspace_root()
            if workspace_root is None:
                render_error(
                    "No Workspace Found",
                    "Run 'ctf init <url>' first, then re-run 'ctf pull --all'.",
                )
                return 1

            async with cli_context.make_client(config) as api:
                from rich.status import Status

                with Status("[cyan]Fetching challenge list…[/cyan]", console=console):
                    try:
                        scraper = ChallengeScraper(api)
                        challenges = await scraper.fetch_challenges(use_cache=False)
                    except APIError as e:
                        render_error("Fetch Failed", str(e))
                        return 1

                if not challenges:
                    render_info("No Challenges", "The server returned no visible challenges.")
                    return 0

                total = len(challenges)
                scaffolded = 0
                files_dl = 0
                failed = []

                console.print(
                    f"\n[bold cyan]⚡ Syncing [white]{total}[/white] challenges "
                    f"→ [white]{workspace_root}[/white][/bold cyan]\n"
                )

                with Progress(
                    SpinnerColumn(style="cyan"),
                    TextColumn("[bold cyan]{task.description}", justify="left"),
                    BarColumn(bar_width=28, style="cyan", complete_style="green"),
                    MofNCompleteColumn(),
                    console=console,
                    transient=False,
                ) as progress:
                    task = progress.add_task("Starting…", total=total)

                    for ch in challenges:
                        ch_id = ch.get("id")
                        ch_name = ch.get("name", f"challenge-{ch_id}")
                        ch_cat = ch.get("category", "misc")
                        ch_slug = cli_context.slugify(ch_name)
                        ch_path = f"{cli_context.slugify(ch_cat)}/{ch_slug}"

                        progress.update(
                            task,
                            description=(
                                f"[magenta]{cli_context.slugify(ch_cat)}[/magenta]"
                                f"[dim]/[/dim][white]{ch_slug}[/white]"
                            ),
                        )

                        try:
                            created = add_challenge(
                                challenge_path=ch_path,
                                challenge_id=ch_id,
                                points=ch.get("value"),
                                workspace_root=workspace_root,
                            )
                            scaffolded += 1

                            if shared_budget.exhausted:
                                console.print(
                                    f"  [yellow]⚠ #{ch_id} download skipped: {escape(str(shared_budget.exhaustion_reason))}[/yellow]"
                                )
                                progress.advance(task)
                                continue

                            try:
                                dl = await download_challenge_files(
                                    api_client=api,
                                    challenge_id=ch_id,
                                    dest_dir=created["root"],
                                    overwrite=overwrite,
                                    show_progress=False,
                                    extract=extract,
                                    delete_archive=delete_archive,
                                    limits=download_limits,
                                    budget=shared_budget,
                                    archive_limits=archive_limits,
                                )
                                if dl:
                                    files_dl += 1
                            except ValueError:
                                pass
                            except APIError as dl_err:
                                console.print(
                                    f"  [yellow]⚠ #{ch_id} file download: {escape(str(dl_err))}[/yellow]"
                                )

                        except Exception as err:
                            failed.append((ch_id, ch_name, str(err)))
                            console.print(
                                f"  [red]✗ #{ch_id} {escape(repr(ch_name))}: {escape(str(err))}[/red]"
                            )

                        progress.advance(task)

                    progress.update(task, description="[green]Done[/green]")

                console.print()
                budget_line = ""
                if shared_budget.exhausted:
                    budget_line = (
                        f"\n[yellow]⚠ Budget limit:[/yellow]   "
                        f"{escape(str(shared_budget.exhaustion_reason))}"
                    )
                console.print(
                    Panel(
                        f"[bold]Challenges total:[/bold]    {total}\n"
                        f"[green]✔ Scaffolded:[/green]        {scaffolded}\n"
                        f"[cyan]📥 Files downloaded:[/cyan]  {files_dl} challenge(s) had files\n"
                        f"[red]✗ Errors:[/red]            {len(failed)}{budget_line}",
                        title="[bold cyan]⚡  Pull All — Complete[/bold cyan]",
                        border_style="cyan",
                        expand=False,
                        padding=(1, 2),
                    )
                )

                if failed:
                    console.print("\n[dim red]Failed challenges:[/dim red]")
                    for fid, fname, ferr in failed:
                        console.print(
                            f"  [red]#{fid}[/red] [white]{fname}[/white] "
                            f"[dim]— {ferr}[/dim]"
                        )

            return 1 if failed else 0

        sys.exit(asyncio.run(_run_all()))

    # ── SINGLE CHALLENGE MODE ─────────────────────────────────────────────────
    cid = challenge_id
    if cid is None:
        meta = detect_challenge_context()
        if meta and meta.get("id"):
            cid = int(meta["id"])
            console.print(
                f"[dim]Auto-detected challenge [cyan]#{cid}[/cyan] "
                f"({meta.get('name', '?')}) from .challenge.json[/dim]"
            )
        else:
            render_error(
                "Challenge ID Required",
                "Provide --id, run inside a challenge directory, or use --all.",
            )
            sys.exit(1)

    dest = out or Path.cwd()

    async def _run():
        from ctfshitcli.file_downloader import download_challenge_files
        from ctfshitcli.ui_renderer import render_download_summary

        async with cli_context.make_client(config) as api:
            try:
                downloaded = await download_challenge_files(
                    api,
                    cid,
                    dest,
                    overwrite,
                    show_progress=True,
                    extract=extract,
                    delete_archive=delete_archive,
                    limits=download_limits,
                    budget=shared_budget,
                    archive_limits=archive_limits,
                )
                render_download_summary(downloaded, shared_budget.failed_files, dest)
                return 0
            except ValueError as e:
                render_info("No Files", str(e))
                return 0
            except APIError as e:
                render_error("Download Failed", str(e))
                return 1

    sys.exit(asyncio.run(_run()))


@click.command("categories")
@click.pass_context
def cmd_categories(ctx):
    """List all challenge categories with solve statistics."""
    config = cli_context.load_config(ctx.obj)

    async def _run():
        from collections import defaultdict

        from rich.status import Status
        from rich.table import Table as RTable

        async with cli_context.make_client(config) as api:
            scraper = ChallengeScraper(api)
            with Status("[cyan]Fetching…[/cyan]", console=console):
                try:
                    challenges = await scraper.fetch_challenges()
                except APIError as e:
                    render_error("Fetch Failed", str(e))
                    return 1

        groups = defaultdict(list)
        for ch in challenges:
            groups[ch.get("category", "Uncategorized")].append(ch)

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

        for cat in sorted(groups):
            chs = groups[cat]
            solved = sum(1 for c in chs if c.get("solved_by_me"))
            pts = sum(c.get("value", 0) for c in chs)
            table.add_row(
                _safe_markup_text(cat),
                str(len(chs)),
                str(solved),
                str(len(chs) - solved),
                str(pts),
            )
        console.print(table)
        return 0

    sys.exit(asyncio.run(_run()))
