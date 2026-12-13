#!/usr/bin/env python3
"""
CTFd Swiss Army Knife CLI v2.0
A definitive, high-performance CTF management CLI.

Commands:
  Workspace: init, add
  API:       list, pull, submit, bulk, track, config, categories
"""

import asyncio
import logging
import re
import sys
from pathlib import Path
from typing import Optional

from rich.markup import escape

from ctfshitcli.security import (
    CredentialRedactionFilter,
    RedactingFormatter,
    is_sensitive_config_key,
    redact_value,
    sanitize_url,
)
from ctfshitcli.submission_outcomes import (
    EXIT_API_ERROR,
    EXIT_NOT_ACCEPTED,
    SubmissionOutcome,
    bulk_exit_code,
    submit_exit_code,
)

# ── Helpers ───────────────────────────────────────────────────────────────────

def _slugify(text: str) -> str:
    """Convert text to a filesystem-safe, URL-friendly slug.

    Examples:
        "PicoCTF 2025"  → "picoctf-2025"
        "SQL Injection!" → "sql-injection"
        "Web/XSS"        → "web-xss"
    """
    text = str(text).lower().strip()
    text = re.sub(r"[^\w\s-]", "", text)   # strip non-word chars
    text = re.sub(r"[\s_/\\]+", "-", text) # spaces / separators → hyphens
    text = re.sub(r"-+", "-", text)        # collapse consecutive hyphens
    text = text.strip("-")
    return text or "challenge"

import click

from ctfshitcli.api_client import APIError, CTFdAPIClient
from ctfshitcli.challenge_scraper import ChallengeScraper
from ctfshitcli.config_manager import ConfigManager, WorkspaceConfigError, load_from_env, resolve_config, resolve_event_url
from ctfshitcli.flag_submitter import FlagSubmitter
from ctfshitcli.hint_manager import HintManager
from ctfshitcli.offline_cache import (
    OfflineCache,
    OfflineCacheError,
    canonical_event_origin,
    inspect_cache,
)
from ctfshitcli.scoreboard_tracker import ScoreboardTracker, default_change_callback
from ctfshitcli.submission_history import find_attempts_result_for_challenge, render_submission_history
from ctfshitcli.ui_renderer import (
    _safe_markup_text,
    console,
    print_header,
    render_challenge_added,
    render_challenges_by_category,
    render_challenges_table,
    render_config_panel,
    render_error,
    render_info,
    render_success,
    render_warning,
    render_workspace_init,
)
from ctfshitcli.watch_daemon import start_watch_daemon
from ctfshitcli.workspace_manager import (
    CONFIG_KEY_ALIASES,
    add_challenge,
    detect_challenge_context,
    find_workspace_root,
    init_workspace,
    update_workspace_config,
)
from ctfshitcli.writeup_exporter import export_writeups_detailed

# ── Logging ───────────────────────────────────────────────────────────────────

class _CTFFileHandler(logging.FileHandler):
    """Dedicated application file log handler managed by _setup_logging."""


def _setup_logging(level: str) -> None:
    log_level = getattr(logging, level.upper(), logging.INFO)
    target_log = Path("ctf_client.log").resolve()
    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)

    formatter = RedactingFormatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    reused_handler: Optional[_CTFFileHandler] = None

    for handler in list(root_logger.handlers):
        if isinstance(handler, _CTFFileHandler):
            if Path(handler.baseFilename).resolve() == target_log and reused_handler is None:
                reused_handler = handler
            else:
                root_logger.removeHandler(handler)
                try:
                    handler.close()
                except OSError:
                    pass

    if reused_handler is None:
        reused_handler = _CTFFileHandler(target_log, encoding="utf-8")
        reused_handler.addFilter(CredentialRedactionFilter())
        root_logger.addHandler(reused_handler)
    elif not any(isinstance(f, CredentialRedactionFilter) for f in reused_handler.filters):
        reused_handler.addFilter(CredentialRedactionFilter())

    reused_handler.setLevel(log_level)
    reused_handler.setFormatter(formatter)


# ── Banner ────────────────────────────────────────────────────────────────────

from rich.align import Align
from rich.panel import Panel as RichPanel


def _print_banner() -> None:
    content = Align.center(
        "[bold white]CSC - CtfShitCli[/bold white]\n"
        "[dim]developed by macallantheroot[/dim]\n"
        "[dim cyan]github.com/macallanTheRoot[/dim cyan]",
        vertical="middle",
    )
    console.print(
        Align.center(
            RichPanel(
                content,
                border_style="cyan",
                padding=(0, 6),
                expand=False,
            )
        )
    )
    console.print()


# ── CLI Group ─────────────────────────────────────────────────────────────────

class CSCGroup(click.Group):
    """click.Group subclass — injects the banner before every help page."""

    def get_help(self, ctx: click.Context) -> str:
        _print_banner()
        return super().get_help(ctx)


@click.group(
    cls=CSCGroup,
    context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 100},
    invoke_without_command=True,
)
@click.option("--env", "-e", type=click.Path(path_type=Path), default=None,
              help="Path to .env file (default: auto-detect .ctf_config.json or .env).")
@click.option("--log-level", "-l",
              type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR"], case_sensitive=False),
              default="INFO", show_default=True, help="Log verbosity (ctf_client.log).")
@click.pass_context
def cli(ctx: click.Context, env: Optional[Path], log_level: str) -> None:
    """CSC-CtfShitCli — CTFd workspace and API management."""
    _setup_logging(log_level)
    ctx.ensure_object(dict)
    ctx.obj["env"] = env
    ctx.obj["log_level"] = log_level
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())



# ── Helpers ───────────────────────────────────────────────────────────────────

def _load_config(ctx_obj: dict) -> ConfigManager:
    env_path = ctx_obj.get("env")
    try:
        return load_from_env(env_path) if env_path else resolve_config()
    except FileNotFoundError as e:
        render_error("Configuration Not Found", str(e))
        sys.exit(1)
    except ValueError as e:
        render_error("Configuration Invalid", str(e))
        sys.exit(1)


def _make_client(config: ConfigManager) -> CTFdAPIClient:
    return CTFdAPIClient(
        base_url=config.ctf_url,
        api_token=config.api_token,
        timeout=config.api_timeout,
        max_retries=config.max_retries,
    )


# ── WORKSPACE COMMANDS ────────────────────────────────────────────────────────

@cli.command("init")
@click.argument("ctf_url")
@click.option("--token", "-t", prompt="API Token", hide_input=True, help="CTFd API token.")
@click.option("--name",  "-n", default="", help="CTF event name (also used to name the workspace folder).")
@click.option("--force", "-f", is_flag=True, help="Overwrite existing config.")
@click.option("--path",  "-p", default=None, type=click.Path(file_okay=False, path_type=Path),
              help="Workspace directory. Auto-derived from --name when omitted (default: ./ctf-workspace).")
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
    # ── Resolve workspace path ──────────────────────────────────────────────
    if path is None:
        folder = _slugify(name) if name.strip() else "ctf-workspace"
        workspace = Path.cwd() / folder
    else:
        workspace = Path(path).resolve()

    workspace.mkdir(parents=True, exist_ok=True)
    ctf_name = name.strip() or "My CTF"

    try:
        init_workspace(workspace, ctf_url, token, ctf_name, force)
        render_workspace_init(workspace, ctf_name, ctf_url)

        # Tell the user the next step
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




@cli.command("add")
@click.argument("challenge_path")
@click.option("--id",     "-i", "challenge_id", type=int, default=None, help="CTFd challenge ID.")
@click.option("--points", "-p", type=int,   default=None, help="Point value.")
@click.option("--desc",   "-d", default="",               help="Pre-fill README description.")
@click.option("--lang",   "-l", default="python",         help="Language template (python, pwn, web).")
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


# ── API COMMANDS ──────────────────────────────────────────────────────────────

def _resolve_offline_expected_origin(ctx_obj: dict, workspace_root: Path) -> Optional[str]:
    """Read non-secret event origin using the same URL source precedence as online/sync commands."""
    raw_url = resolve_event_url(env_path=ctx_obj.get("env"), workspace_root=workspace_root)
    if not raw_url:
        return None
    return canonical_event_origin(raw_url)


@cli.command("list")
@click.option("--category", "-c", default=None, help="Filter by category.")
@click.option("--flat",     "-f", is_flag=True, help="Flat table (no category grouping).")
@click.option("--no-cache",       is_flag=True, help="Force fresh fetch.")
@click.option("--offline",        is_flag=True, help="Read from local offline cache.")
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
            expected_origin = _resolve_offline_expected_origin(ctx.obj, root)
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
            render_info("No Challenges Found",
                        f"No challenges{f' in [{category}]' if category else ''}.")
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

    config = _load_config(ctx.obj)

    async def _run():
        from rich.status import Status
        async with _make_client(config) as api:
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
            render_info("No Challenges Found",
                        f"No challenges{f' in [{category}]' if category else ''}.")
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


@cli.command("scrape", hidden=True)
@click.option("--category", default=None)
@click.option("--no-files", is_flag=True)
@click.pass_context
def cmd_scrape(ctx, category, no_files):
    """[Deprecated] Use 'list' instead."""
    render_warning("Deprecated", "'scrape' has been renamed to 'list'.")
    ctx.invoke(cmd_list, category=category, flat=no_files, no_cache=False)


@cli.command("pull")
@click.option("--id",        "-i", "challenge_id", type=int, default=None,
              help="Challenge ID (auto-detected from .challenge.json if omitted).")
@click.option("--out",       "-o", type=click.Path(file_okay=False, path_type=Path), default=None,
              help="Output directory (default: cwd). Ignored when --all is used.")
@click.option("--overwrite", "-f", is_flag=True, help="Re-download already-existing files.")
@click.option("--all",       "-a", "pull_all",   is_flag=True,
              help="Sync ALL challenges: scaffold directories and download every attachment.")
@click.option("--extract",   "-e", is_flag=True, help="Extract downloaded archives.")
@click.option("--delete-archive", is_flag=True, help="Delete archives after extraction.")
@click.option("--max-file-mb", type=click.IntRange(1, 4096), default=256, show_default=True,
              help="Maximum size per downloaded file in MiB.")
@click.option("--max-total-mb", type=click.IntRange(1, 16384), default=1024, show_default=True,
              help="Maximum aggregate download budget in MiB.")
@click.option("--max-extract-mb", type=click.IntRange(1, 8192), default=256, show_default=True,
              help="Maximum total extracted archive size in MiB.")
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

    config = _load_config(ctx.obj)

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

            # Workspace root is required for add_challenge to know where to write
            workspace_root = find_workspace_root()
            if workspace_root is None:
                render_error(
                    "No Workspace Found",
                    "Run 'ctf init <url>' first, then re-run 'ctf pull --all'.",
                )
                return 1

            async with _make_client(config) as api:
                # ── Fetch challenge list ──────────────────────────────────────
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

                total     = len(challenges)
                scaffolded = 0
                files_dl  = 0
                failed    = []  # list of (id, name, reason)

                console.print(
                    f"\n[bold cyan]⚡ Syncing [white]{total}[/white] challenges "
                    f"→ [white]{workspace_root}[/white][/bold cyan]\n"
                )

                # ── Per-challenge progress bar ────────────────────────────────
                with Progress(
                    SpinnerColumn(style="cyan"),
                    TextColumn("[bold cyan]{task.description}", justify="left"),
                    BarColumn(bar_width=28, style="cyan", complete_style="green"),
                    MofNCompleteColumn(),
                    console=console,
                    transient=False,
                ) as progress:
                    task = progress.add_task(
                        "Starting…", total=total
                    )

                    for ch in challenges:
                        ch_id   = ch.get("id")
                        ch_name = ch.get("name", f"challenge-{ch_id}")
                        ch_cat  = ch.get("category", "misc")
                        ch_slug = _slugify(ch_name)
                        ch_path = f"{_slugify(ch_cat)}/{ch_slug}"

                        progress.update(
                            task,
                            description=(
                                f"[magenta]{_slugify(ch_cat)}[/magenta]"
                                f"[dim]/[/dim][white]{ch_slug}[/white]"
                            ),
                        )

                        try:
                            # 1. Scaffold directory + templates
                            created = add_challenge(
                                challenge_path=ch_path,
                                challenge_id=ch_id,
                                points=ch.get("value"),
                                workspace_root=workspace_root,
                            )
                            scaffolded += 1

                            # 2. Always attempt file download.
                            #    The challenge LIST endpoint does NOT include the
                            #    `files` field — only the detail endpoint does.
                            #    We can't pre-check; just try and handle gracefully.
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
                                # Challenge has no attached files — not an error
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

                # ── Summary panel ─────────────────────────────────────────────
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

    dest = (out or Path.cwd())

    async def _run():
        from ctfshitcli.file_downloader import download_challenge_files
        from ctfshitcli.ui_renderer import render_download_summary
        async with _make_client(config) as api:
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




@cli.command("submit")
@click.argument("flag")
@click.option("--id", "-i", "challenge_id", type=int, default=None,
              help="Challenge ID (auto-detected from .challenge.json if omitted).")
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
    config = _load_config(ctx.obj)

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
            render_error("Challenge ID Required",
                         "Provide --id or run inside a challenge directory.")
            sys.exit(1)
    elif isinstance(cid, bool) or cid <= 0:
        render_error("Invalid Challenge ID", f"Challenge ID must be a positive integer, got {cid!r}.")
        sys.exit(1)

    local_dir_matches = valid_cwd_id is not None and valid_cwd_id == cid
    if cwd_meta is not None and not local_dir_matches:
        render_warning(
            "Local Challenge Mismatch",
            f"Current directory belongs to challenge #{valid_cwd_id if valid_cwd_id is not None else '?'}, "
            f"not #{cid}. Local history and metadata in {Path.cwd()} will not be modified.",
        )

    # Apply flag_format if configured and applicable
    fmt = config.flag_format
    if fmt and "{}" in fmt:
        prefix = fmt.split("{")[0]
        if not flag.startswith(prefix):
            flag = fmt.format(flag)
            console.print(f"[dim]Auto-formatted flag: [cyan]{_safe_markup_text(flag)}[/cyan][/dim]")

    async def _run():
        from rich.status import Status
        async with _make_client(config) as api:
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


@cli.command("bulk")
@click.argument("csv_file", type=click.Path(exists=True, path_type=Path))
@click.option("--details",   "-d", is_flag=True, help="Show per-flag results.")
@click.option("--no-jitter",       is_flag=True, help="Disable random delays between submissions.")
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
    config = _load_config(ctx.obj)

    async def _run():
        async with _make_client(config) as api:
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


@cli.command("track")
@click.option("--teams", "-t", multiple=True, help="Team name(s) to focus on.")
@click.option("--limit", "-n", type=int, default=10, show_default=True,
              help="Number of teams to display.")
@click.pass_context
def cmd_track(ctx, teams, limit):
    """
    Real-time scoreboard tracking. Press Ctrl+C to stop.

    \b
    Examples:
      ctf track
      ctf track --teams "MyTeam" "Rivals" --limit 20
    """
    config = _load_config(ctx.obj)

    async def _run():
        from rich.status import Status
        async with _make_client(config) as api:
            tracker = ScoreboardTracker(
                api, poll_interval=config.poll_interval,
                target_teams=list(teams) or None
            )
            tracker.add_callback(default_change_callback)
            print_header("Live Scoreboard Tracker")
            with Status("[cyan]Fetching scoreboard…[/cyan]", console=console):
                await tracker.fetch_and_display_scoreboard(limit=limit)
            render_success("Tracking Active",
                           f"Polling every {config.poll_interval}s. Ctrl+C to stop.")
            await tracker.start_polling()
            try:
                while True:
                    await asyncio.sleep(1)
            except KeyboardInterrupt:
                console.print("\n[yellow]Stopping…[/yellow]")
                await tracker.stop_polling()
                render_info("Tracking Stopped", "Session ended.")
                return 0

    try:
        sys.exit(asyncio.run(_run()))
    except APIError as e:
        render_error("Tracking Failed", str(e))
        sys.exit(1)


@cli.command("config")
@click.pass_context
def cmd_config(ctx):
    """Display and validate current configuration."""
    config = _load_config(ctx.obj)
    print_header("Configuration")
    render_config_panel(config)

    async def _run():
        from rich.status import Status
        async with _make_client(config) as api:
            with Status("[cyan]Validating token…[/cyan]", console=console):
                valid = await api.check_token_validity()
        if valid:
            render_success("Token Valid", "API token is active.")
            return 0
        render_error(
            "Invalid Token",
            "Token is invalid or expired.\nUpdate it with: ctf set token --prompt",
        )
        return 1

    sys.exit(asyncio.run(_run()))


def _render_config_key_aliases() -> None:
    from rich.table import Table as RTable

    t = RTable(border_style="bright_black", header_style="bold cyan", show_header=True)
    t.add_column("Alias", style="cyan", width=16)
    t.add_column("Config Key", style="white", width=16)
    for alias, canon in sorted(CONFIG_KEY_ALIASES.items()):
        if alias != canon:
            t.add_row(alias, canon)
    console.print(t)


def _prompt_config_value(canonical_key: str) -> str:
    if sys.stdin.isatty():
        entered = click.prompt(
            f"Enter value for {canonical_key}",
            hide_input=is_sensitive_config_key(canonical_key),
        )
    else:
        line = sys.stdin.readline()
        if not line:
            raise click.Abort()
        entered = line.rstrip("\r\n")

    if not entered.strip():
        raise click.Abort()
    return entered


@cli.command("set")
@click.argument("key")
@click.argument("value", required=False, default=None)
@click.option(
    "--prompt",
    "-p",
    is_flag=True,
    help="Prompt interactively for VALUE (input is hidden for sensitive keys to avoid shell history exposure).",
)
@click.pass_context
def cmd_set(ctx, key, value, prompt):
    """
    Update a single config value in the workspace .ctf_config.json.

    \b
    Keys (aliases accepted):
      token   / ctf_token           — API token (sensitive)
      llm     / llm_api_key         — External AI API key (sensitive)
      discord / discord_webhook_url — Discord webhook URL (sensitive)
      url     / ctf_url             — CTFd platform URL
      name    / ctf_name            — CTF event name
      timeout / api_timeout         — Request timeout in seconds
      retries / max_retries         — Max retry attempts
      poll    / poll_interval       — Scoreboard poll interval in seconds
      log     / log_level           — Log level (DEBUG/INFO/WARNING/ERROR)
      flag_format                   — Flag format template (e.g. CTF{})

    \b
    Prefer --prompt for sensitive keys so secrets are not recorded in shell history
    or process arguments; positional VALUE remains supported for backward compatibility.

    \b
    Examples:
      ctf set token --prompt              # hidden interactive secret entry
      ctf set token ctfd_abc123...        # legacy positional update
      ctf set url https://ctf.example.com # fix the base URL
      ctf set timeout 30                  # increase request timeout
      ctf set name "My CTF 2025"          # rename the event
    """
    if prompt and value is not None:
        raise click.UsageError("Cannot pass both VALUE and --prompt.", ctx=ctx)
    if not prompt and value is None:
        raise click.UsageError("Missing argument 'VALUE'. Provide VALUE or pass --prompt.", ctx=ctx)

    if prompt:
        canonical_hint = CONFIG_KEY_ALIASES.get(key.lower().replace("-", "_"))
        if canonical_hint is None:
            valid = sorted(set(CONFIG_KEY_ALIASES.keys()))
            render_error(
                "Invalid Key or Value",
                f"Unknown config key {key!r}.\nValid keys: {', '.join(valid)}",
            )
            _render_config_key_aliases()
            sys.exit(1)
        try:
            value = _prompt_config_value(canonical_hint)
        except (click.Abort, KeyboardInterrupt, EOFError):
            render_warning("Cancelled", "Configuration update aborted; no changes were written.")
            sys.exit(1)

    if value is None:
        raise click.UsageError("Missing argument 'VALUE'. Provide VALUE or pass --prompt.", ctx=ctx)

    try:
        canonical, written = update_workspace_config(key, value)
    except FileNotFoundError as e:
        render_error("Workspace Not Found", str(e))
        sys.exit(1)
    except ValueError as e:
        render_error("Invalid Key or Value", str(e))
        _render_config_key_aliases()
        sys.exit(1)
    except OSError as e:
        render_error("Configuration Write Failed", str(e))
        sys.exit(1)

    if is_sensitive_config_key(canonical):
        display = escape(redact_value(written, empty_placeholder="<empty>"))
    elif canonical == "ctf_url":
        display = escape(sanitize_url(str(written)))
    else:
        display = _safe_markup_text(written)

    console.print(
        f"\n[bold green]✔[/bold green]  [bold]{canonical}[/bold] "
        f"updated → [cyan]{display}[/cyan]\n"
    )
    if canonical == "ctf_url":
        ws_root = find_workspace_root()
        if ws_root is not None:
            try:
                new_origin = canonical_event_origin(str(written))
                insp = inspect_cache(ws_root, expected_origin=new_origin)
                if insp.status == "identity_mismatch":
                    render_warning(
                        "Offline Cache Mismatch",
                        "Existing ctf_cache.db belongs to a different event origin and will not be reused for this URL. "
                        "Back up or remove ctf_cache.db (and any -wal/-shm sidecars) before running 'ctf sync --offline' for the new event.",
                    )
            except ValueError:
                pass
    console.print(
        "[dim]Run [bold]ctf config[/bold] to verify, "
        "or [bold]ctf list[/bold] to test the connection.[/dim]\n"
    )



@cli.command("categories")
@click.pass_context
def cmd_categories(ctx):
    """List all challenge categories with solve statistics."""
    config = _load_config(ctx.obj)

    async def _run():
        from collections import defaultdict

        from rich.status import Status
        from rich.table import Table as RTable

        async with _make_client(config) as api:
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
            border_style="bright_black", header_style="bold cyan",
        )
        table.add_column("Category",  style="bold magenta", width=20)
        table.add_column("Total",     width=7,  justify="right")
        table.add_column("Solved",    style="green", width=7, justify="right")
        table.add_column("Remaining", style="red",   width=10, justify="right")
        table.add_column("Points",    style="yellow", width=10, justify="right")

        for cat in sorted(groups):
            chs    = groups[cat]
            solved = sum(1 for c in chs if c.get("solved_by_me"))
            pts    = sum(c.get("value", 0) for c in chs)
            table.add_row(_safe_markup_text(cat), str(len(chs)), str(solved),
                          str(len(chs) - solved), str(pts))
        console.print(table)
        return 0

    sys.exit(asyncio.run(_run()))




# ── V3.0 COMMANDS ─────────────────────────────────────────────────────────────

@cli.group("hint")
def cmd_hint_group():
    """Manage challenge hints."""
    pass

@cmd_hint_group.command("list")
@click.option("--id", "-i", "challenge_id", type=int, default=None, help="Challenge ID.")
@click.pass_context
def cmd_hint_list(ctx, challenge_id):
    """List hints for a challenge."""
    config = _load_config(ctx.obj)
    cid = challenge_id
    if cid is None:
        meta = detect_challenge_context()
        if meta and meta.get("id"):
            cid = int(meta["id"])
        else:
            render_error("ID Required", "Provide --id or run inside a challenge directory.")
            sys.exit(1)

    async def _run():
        async with _make_client(config) as api:
            hm = HintManager(api)
            await hm.list_hints(cid)
    sys.exit(asyncio.run(_run()))

@cmd_hint_group.command("unlock")
@click.option("--id", "-i", "hint_id", type=int, required=True, help="Hint ID to unlock.")
@click.option("--yes", "-y", is_flag=True, help="Skip confirmation prompt.")
@click.pass_context
def cmd_hint_unlock(ctx, hint_id, yes):
    """Unlock a specific hint."""
    config = _load_config(ctx.obj)
    async def _run():
        async with _make_client(config) as api:
            hm = HintManager(api)
            await hm.unlock_hint(hint_id, confirmed=yes)
    sys.exit(asyncio.run(_run()))


@cli.command("submissions")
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
        render_error("Invalid Challenge ID", f"Challenge ID must be a positive integer, got {cid!r}.")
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


@cli.group("export")
def cmd_export_group():
    """Export workspace data."""
    pass

@cmd_export_group.command("writeups")
@click.option("--out", "-o", default="writeups.md", help="Output Markdown file.")
def cmd_export_writeups(out):
    """Export solved challenges to a Markdown writeup."""
    root = find_workspace_root()
    if not root:
        render_error("No Workspace", "Run 'ctf init' first.")
        sys.exit(1)

    result = export_writeups_detailed(root, Path(out))
    for warn in result.warnings[:5]:
        render_warning("Export Warning", warn)
    if result.success:
        console.print(f"\n[green]✔ Writeups exported: {result.exported_count} challenges[/green]")
        sys.exit(0)
    if result.status == "no_solved":
        render_info("No Solved Challenges", result.error or "No solved challenges found to export.")
    else:
        render_error("Export Failed", result.error or "Writeup export failed.")
    sys.exit(1)


@cli.command("watch")
@click.option("--all", "-a", "watch_all", is_flag=True, help="Watch entire workspace.")
@click.pass_context
def cmd_watch(ctx, watch_all):
    """Watch for flag.txt changes and auto-submit."""
    config = _load_config(ctx.obj)
    root = find_workspace_root()
    if not root:
        render_error("No Workspace", "Run 'ctf init' first.")
        sys.exit(1)

    target_dir = root if watch_all else Path.cwd()

    async def _run():
        async with _make_client(config) as api:
            await start_watch_daemon(target_dir, api, config, workspace_root=root)
        return 0

    try:
        sys.exit(asyncio.run(_run()))
    except ValueError as e:
        render_error("Watch Configuration Error", str(e))
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(0)


@cli.command("sync")
@click.option("--offline", is_flag=True, help="Sync challenges to offline cache.")
@click.pass_context
def cmd_sync(ctx, offline):
    """Sync workspace data."""
    if not offline:
        render_error("Missing Option", "Currently only --offline sync is supported.")
        sys.exit(1)

    config = _load_config(ctx.obj)
    root = find_workspace_root()
    if not root:
        render_error("No Workspace", "Run 'ctf init' first.")
        sys.exit(1)

    async def _run():
        import sqlite3
        from rich.status import Status

        from ctfshitcli.api_client import AuthenticationError
        from ctfshitcli.challenge_scraper import ChallengeScraper

        async with _make_client(config) as api:
            scraper = ChallengeScraper(api)
            with Status("[cyan]Fetching for offline cache…[/cyan]", console=console):
                try:
                    challenges = await scraper.fetch_challenges(use_cache=False)
                except APIError as e:
                    render_error("Fetch Failed", str(e))
                    return 1

                team_solves = None
                try:
                    team_info = await api.get_team_solves()
                    if isinstance(team_info, dict) and isinstance(team_info.get("solves"), list):
                        parsed_ids = set()
                        for item in team_info["solves"]:
                            if isinstance(item, dict):
                                cid = item.get("challenge_id")
                                if isinstance(cid, int) and not isinstance(cid, bool) and cid > 0:
                                    parsed_ids.add(cid)
                        team_solves = parsed_ids
                except AuthenticationError as e:
                    render_error("Fetch Failed", str(e))
                    return 1
                except APIError as e:
                    render_warning("Team Solves Unavailable", f"Continuing without team solve data: {e}")

            try:
                expected_origin = canonical_event_origin(config.ctf_url)
                with OfflineCache(root, expected_origin=expected_origin) as cache:
                    count = cache.replace_snapshot(
                        challenges,
                        solved_team_ids=team_solves,
                        event_origin=expected_origin,
                        event_name=config.ctf_name,
                    )
            except (OfflineCacheError, sqlite3.Error, OSError, ValueError) as e:
                render_error("Sync Failed", str(e))
                return 1

            render_success("Sync Complete", f"Cached {count} challenges.")
            return 0
    sys.exit(asyncio.run(_run()))


@cli.group("script")
def cmd_script_group():
    """Generate universal CTF solution scripts."""
    pass

@cmd_script_group.command("list")
def cmd_script_list():
    """List available CTF solution scripts."""
    from rich.table import Table as RTable

    from ctfshitcli.script_manager import get_available_scripts
    
    scripts_by_category = get_available_scripts()
    
    table = RTable(
        title="[bold cyan]🛠️ Available CTF Scripts[/bold cyan]",
        border_style="bright_black", header_style="bold cyan",
    )
    table.add_column("Category", style="bold yellow", width=15)
    table.add_column("Script Name", style="bold magenta", width=25)
    table.add_column("Description", style="white")
    
    for category, scripts in scripts_by_category.items():
        first = True
        for name, desc in scripts.items():
            if first:
                table.add_row(category, name, desc)
                first = False
            else:
                table.add_row("", name, desc)
                
    console.print(table)
    return 0

@cmd_script_group.command("generate")
@click.argument("script_name")
@click.option("--out", "-o", type=click.Path(file_okay=False, path_type=Path), default=None,
              help="Output directory (default: cwd).")
@click.option("--force", "-f", is_flag=True, help="Overwrite existing script file.")
def cmd_script_generate(script_name, out, force):
    """Generate a specific CTF solution script in the current directory."""
    from ctfshitcli.script_manager import generate_script

    dest = (out or Path.cwd())
    try:
        file_path = generate_script(script_name, dest, force=force)
        render_success("Script Generated", f"Saved to {file_path}")
        sys.exit(0)
    except FileExistsError as e:
        render_error("File Exists", str(e))
        sys.exit(1)
    except ValueError as e:
        render_error("Generation Failed", str(e))
        # Provide helpful hint
        from ctfshitcli.script_manager import get_available_scripts
        available = []
        for cat_scripts in get_available_scripts().values():
            available.extend(cat_scripts.keys())
        console.print(f"[dim]Available scripts: {', '.join(available)}[/dim]")
        sys.exit(1)
    except Exception as e:
        render_error("Error", f"Failed to generate script: {e}")
        sys.exit(1)


@cli.group("ai")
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
    config: Optional[ConfigManager] = None
    if dry_run:
        env_path = ctx.obj.get("env")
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
        config = _load_config(ctx.obj)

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


def main() -> None:
    """Installed entry point — called by the `ctf` console script."""
    cli(prog_name="ctf")


if __name__ == "__main__":
    main()
