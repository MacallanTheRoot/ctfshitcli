#!/usr/bin/env python3
"""
CTFd Swiss Army Knife CLI v3.0
Composition root for the ctfshitcli Click CLI.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional

import click
from rich.align import Align
from rich.panel import Panel as RichPanel

from ctfshitcli.commands import register_commands
from ctfshitcli.i18n import language_context, normalize_language, reset_language, resolve_language, set_language, t
from ctfshitcli.security import CredentialRedactionFilter, RedactingFormatter
from ctfshitcli.terminal_theme import THEME_TOKENS
from ctfshitcli.ui_renderer import console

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


def _print_banner() -> None:
    brand_style = THEME_TOKENS["brand"]
    border_style = THEME_TOKENS["border"]
    accent_style = THEME_TOKENS["accent_secondary"]
    content = Align.center(
        f"[{brand_style}]CSC - CtfShitCli[/{brand_style}]\n"
        f"[dim]{t('banner.developed_by')}[/dim]\n"
        f"[{accent_style}]github.com/macallanTheRoot[/{accent_style}]",
        vertical="middle",
    )
    console.print(
        Align.center(
            RichPanel(
                content,
                border_style=border_style,
                padding=(0, 6),
                expand=False,
            )
        )
    )
    console.print()


# ── CLI Group ─────────────────────────────────────────────────────────────────


def _root_value_taking_options(root_ctx: click.Context) -> dict[str, int]:
    """Return mapping of root option flags -> nargs for non-flag Click options."""
    fallback = {"--env": 1, "-e": 1, "--log-level": 1, "-l": 1, "--lang": 1}
    cmd = getattr(root_ctx, "command", None)
    params = getattr(cmd, "params", None)
    if not params:
        return fallback
    mapping: dict[str, int] = {}
    for param in params:
        if isinstance(param, click.Option) and not param.is_flag:
            nargs = max(1, int(getattr(param, "nargs", 1) or 1))
            for opt in (*param.opts, *param.secondary_opts):
                if opt:
                    mapping[opt] = nargs
    return mapping or fallback


def _resolve_help_language(ctx: click.Context) -> str:
    """Resolve --lang / CTF_LANG even when eager --help runs before the root callback."""
    cur: Optional[click.Context] = ctx
    while cur is not None:
        raw = cur.params.get("lang")
        norm = normalize_language(raw) if raw is not None else None
        if norm is not None:
            return norm
        cur = cur.parent

    root_ctx = ctx.find_root()
    raw_args = (root_ctx.obj or {}).get("_raw_root_args")
    args_seq = tuple(raw_args) if raw_args is not None else tuple(sys.argv[1:])
    value_opts = _root_value_taking_options(root_ctx)
    long_value_opts = tuple(opt for opt in value_opts if opt.startswith("--"))

    last_lang: Optional[str] = None
    idx = 0
    while idx < len(args_seq):
        arg = args_seq[idx]
        if arg == "--" or not arg.startswith("-") or arg == "-":
            break
        if arg == "--lang":
            if idx + 1 < len(args_seq):
                norm = normalize_language(args_seq[idx + 1])
                if norm is not None:
                    last_lang = norm
                idx += 2
            else:
                idx += 1
            continue
        if arg.startswith("--lang="):
            norm = normalize_language(arg.split("=", 1)[1])
            if norm is not None:
                last_lang = norm
            idx += 1
            continue
        if arg in value_opts:
            idx += 1 + value_opts[arg]
            continue
        if any(arg.startswith(opt + "=") for opt in long_value_opts):
            idx += 1
            continue
        if not arg.startswith("--") and len(arg) > 2:
            consumed_next = False
            for pos, ch in enumerate(arg[1:], start=1):
                short_opt = f"-{ch}"
                if short_opt in value_opts:
                    # Remaining characters in the cluster are the attached value;
                    # only consume subsequent argv tokens if this option ends the cluster.
                    if pos == len(arg) - 1:
                        idx += 1 + value_opts[short_opt]
                        consumed_next = True
                    break
            if consumed_next:
                continue
        idx += 1

    if last_lang is not None:
        return last_lang
    return resolve_language(None)


class CSCGroup(click.Group):
    """click.Group subclass — injects the banner before every help page."""

    def parse_args(self, ctx: click.Context, args):
        ctx.ensure_object(dict)
        ctx.obj["_raw_root_args"] = tuple(args)
        return super().parse_args(ctx, args)

    def get_help(self, ctx: click.Context) -> str:
        with language_context(_resolve_help_language(ctx)):
            _print_banner()
            return super().get_help(ctx)

    def resolve_command(self, ctx: click.Context, args):
        ctx.ensure_object(dict)
        ctx.obj["_raw_sub_args"] = tuple(args)
        return super().resolve_command(ctx, args)


_READ_ONLY_NO_FILE_LOG_COMMANDS = frozenset({"doctor", "status", "stats", "report", "profile", "completion"})


@click.group(
    cls=CSCGroup,
    context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 100},
    invoke_without_command=True,
)
@click.option(
    "--env",
    "-e",
    type=click.Path(path_type=Path),
    default=None,
    help="Path to .env file (default: auto-detect .ctf_config.json or .env).",
)
@click.option(
    "--log-level",
    "-l",
    type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR"], case_sensitive=False),
    default="INFO",
    show_default=True,
    help="Log verbosity (ctf_client.log).",
)
@click.option(
    "--lang",
    type=click.Choice(["en", "tr"], case_sensitive=False),
    default=None,
    help="Display language for local human-readable output (en or tr; overrides CTF_LANG).",
)
@click.pass_context
def cli(ctx: click.Context, env: Optional[Path], log_level: str, lang: Optional[str]) -> None:
    """CSC-CtfShitCli — CTFd workspace and API management."""
    ctx.ensure_object(dict)
    effective_lang = resolve_language(lang)
    lang_token = set_language(effective_lang)
    ctx.call_on_close(lambda: reset_language(lang_token))
    raw_sub_args = ctx.obj.get("_raw_sub_args", ())
    is_read_only_no_log = (
        ctx.invoked_subcommand in _READ_ONLY_NO_FILE_LOG_COMMANDS
        or (ctx.invoked_subcommand == "list" and "--offline" in raw_sub_args)
        or (ctx.invoked_subcommand in ("export", "import") and "--dry-run" in raw_sub_args)
    )
    if is_read_only_no_log:
        root_logger = logging.getLogger()
        suspended = [h for h in list(root_logger.handlers) if isinstance(h, _CTFFileHandler)]
        for handler in suspended:
            root_logger.removeHandler(handler)
        if suspended:
            def _restore_file_handlers() -> None:
                for handler in suspended:
                    if handler not in root_logger.handlers:
                        root_logger.addHandler(handler)

            ctx.call_on_close(_restore_file_handlers)
    else:
        _setup_logging(log_level)
    ctx.ensure_object(dict)
    ctx.obj["env"] = env
    ctx.obj["log_level"] = log_level
    ctx.obj["lang"] = effective_lang
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())


register_commands(cli)


def main() -> None:
    """Installed entry point — called by the `ctf` console script."""
    cli(prog_name="ctf")


if __name__ == "__main__":
    main()
