"""Explicit read-only interactive local challenge browser (`T6.5`).

Browses already-fetched local offline-cache records in a TTY without initiating
downloads, flag submissions, hint unlocks, script execution, or network calls.
"""

from __future__ import annotations

import os
import stat
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ctfshitcli.i18n import t
from ctfshitcli.models import OfflineChallengeListResult
from ctfshitcli.security import (
    ensure_contained_path,
    read_safe_json_file,
    redact_text,
    sanitize_url,
    strip_control_chars,
)
from ctfshitcli.terminal_theme import THEME_TOKENS, glyphs_for_console
from ctfshitcli.ui_renderer import _safe_markup_text, console, render_error, render_info, render_warning
from ctfshitcli.workspace_manager import CHALLENGE_META_FILENAME, MAX_CONFIG_JSON_BYTES, slugify


@dataclass(frozen=True)
class BrowserLimits:
    """Finite resource and interaction safety limits for the local challenge browser."""

    page_size: int = 15
    max_browsable_records: int = 5_000
    max_input_chars: int = 128
    max_invalid_attempts: int = 50
    max_session_turns: int = 500

    def __post_init__(self) -> None:
        for name in (
            "page_size",
            "max_browsable_records",
            "max_input_chars",
            "max_invalid_attempts",
            "max_session_turns",
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")


@dataclass(frozen=True)
class LocalChallengeDetail:
    """Non-sensitive local metadata view for a single cached challenge."""

    challenge_id: int
    name: str
    category: str
    points: int
    solved_by_me: bool
    solved_by_team: Optional[bool]
    file_count: int
    local_dir_relpath: Optional[str]
    local_dir_exists: bool
    cache_synced_at: Optional[str]
    cache_is_stale: Optional[bool]
    cache_origin_label: str
    cache_team_state: Optional[str] = None
    local_dir_status: str = "missing"
    local_dir_conflict_id: Optional[int] = None


@dataclass(frozen=True)
class CategoryBreakdownRow:
    """Read-only category and solved-state summary row."""

    category: str
    total: int
    solved: int
    team_solved: int
    remaining: int
    points: int


def is_interactive_terminal() -> bool:
    """Return True only when both stdin and stdout are attached to an interactive TTY."""
    in_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
    out_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
    return in_tty and out_tty


def compute_local_category_breakdown(
    challenges: Sequence[Dict[str, Any]],
) -> Tuple[CategoryBreakdownRow, ...]:
    """Compute sorted category & solved-state summary rows from cached challenge dicts."""
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ch in challenges:
        cat = str(ch.get("category") or "Uncategorized")
        groups[cat].append(ch)

    rows: List[CategoryBreakdownRow] = []
    for cat in sorted(groups):
        items = groups[cat]
        solved = sum(1 for c in items if c.get("solved_by_me") is True)
        team_solved = sum(
            1 for c in items if c.get("solved_by_me") is not True and c.get("solved_by_team") is True
        )
        points = sum(int(c.get("value") or 0) for c in items)
        rows.append(
            CategoryBreakdownRow(
                category=cat,
                total=len(items),
                solved=solved,
                team_solved=team_solved,
                remaining=len(items) - solved,
                points=points,
            )
        )
    return tuple(rows)


def _read_local_dir_challenge_id(ch_dir: Path, root_resolved: Path) -> Tuple[str, Optional[int]]:
    """Read-only, symlink-safe `.challenge.json` ID lookup without retaining secret fields."""
    try:
        ensure_contained_path(root_resolved, ch_dir, allow_equal=False)
        meta_path = ch_dir / CHALLENGE_META_FILENAME
        st = os.lstat(meta_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            return "unverified", None
        raw = read_safe_json_file(meta_path, max_bytes=MAX_CONFIG_JSON_BYTES)
    except (OSError, ValueError):
        return "unverified", None
    if not isinstance(raw, dict):
        return "unverified", None
    raw_id = raw.get("id")
    if isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id > 0:
        return "found", raw_id
    if isinstance(raw_id, str):
        stripped = raw_id.strip()
        if stripped.isascii() and stripped.isdigit():
            parsed = int(stripped)
            if parsed > 0:
                return "found", parsed
    return "unverified", None


def _check_local_dir_presence(
    workspace_root: Path,
    category: Optional[str],
    name: str,
    challenge_id: int = 0,
) -> Tuple[Optional[str], bool, str, Optional[int]]:
    """Read-only contained check for `<workspace>/<slug(category)>/<slug(name)>` without following symlinks."""
    try:
        if category is None:
            candidate_cats: Tuple[str, ...] = ("misc",)
        elif category == "":
            # Explicit empty category scaffolds under `challenge/`, whereas OfflineCache
            # normalizes omitted API `category` to `""` while pull_all_challenges uses `misc/`.
            candidate_cats = ("challenge", "misc")
        else:
            candidate_cats = (category,)

        ch_slug = slugify(name or "challenge")
        root_resolved = workspace_root.resolve()
        primary_relpath: Optional[str] = None
        first_unverified_relpath: Optional[str] = None
        first_conflict: Optional[Tuple[str, int]] = None

        for cat_candidate in candidate_cats:
            cat_slug = slugify(cat_candidate)
            relpath = f"{cat_slug}/{ch_slug}"
            if primary_relpath is None:
                primary_relpath = relpath

            cat_dir = workspace_root / cat_slug
            ch_dir = cat_dir / ch_slug
            try:
                st_cat = os.lstat(cat_dir)
                if stat.S_ISLNK(st_cat.st_mode) or not stat.S_ISDIR(st_cat.st_mode):
                    continue
                st_ch = os.lstat(ch_dir)
                if stat.S_ISLNK(st_ch.st_mode) or not stat.S_ISDIR(st_ch.st_mode):
                    continue
                ensure_contained_path(root_resolved, ch_dir, allow_equal=False)
            except (OSError, ValueError):
                continue

            id_state, found_id = _read_local_dir_challenge_id(ch_dir, root_resolved)
            if challenge_id > 0 and id_state == "found" and found_id is not None:
                if found_id == challenge_id:
                    return relpath, True, "present", None
                if first_conflict is None:
                    first_conflict = (relpath, found_id)
                continue
            if first_unverified_relpath is None:
                first_unverified_relpath = relpath

        if first_unverified_relpath is not None:
            return first_unverified_relpath, True, "unverified", None
        if first_conflict is not None:
            return first_conflict[0], False, "id_mismatch", first_conflict[1]
        return primary_relpath, False, "missing", None
    except (OSError, ValueError):
        return None, False, "missing", None


def build_local_challenge_detail(
    ch: Dict[str, Any],
    *,
    workspace_root: Path,
    result: OfflineChallengeListResult,
) -> LocalChallengeDetail:
    """Build a strictly non-sensitive LocalChallengeDetail allowlist from a cached challenge row."""
    raw_id = ch.get("id", 0)
    cid = int(raw_id) if isinstance(raw_id, int) and not isinstance(raw_id, bool) else 0
    name = str(ch.get("name") or "")
    raw_category = ch.get("category")
    category = "" if raw_category is None else str(raw_category)
    raw_val = ch.get("value")
    points = int(raw_val) if isinstance(raw_val, int) and not isinstance(raw_val, bool) else 0
    solved_by_me = ch.get("solved_by_me") is True
    raw_sbt = ch.get("solved_by_team")
    solved_by_team: Optional[bool] = raw_sbt if isinstance(raw_sbt, bool) else None
    raw_files = ch.get("files")
    file_count = len(raw_files) if isinstance(raw_files, list) else 0

    dir_cat: Optional[str] = None if raw_category is None else str(raw_category)
    relpath, exists, dir_status, conflict_id = _check_local_dir_presence(
        workspace_root,
        dir_cat,
        name,
        challenge_id=cid,
    )

    meta = result.cache_meta
    if meta is None:
        origin_label = t("status.val.unverified")
        synced_at = None
        is_stale = None
        team_state = None
    else:
        synced_at = meta.last_sync_at
        is_stale = meta.is_stale
        team_state = meta.team_state
        if meta.is_legacy:
            origin_label = t("status.val.legacy")
        elif meta.event_origin:
            origin_label = sanitize_url(meta.event_origin)
        else:
            origin_label = t("status.val.unverified")

    return LocalChallengeDetail(
        challenge_id=cid,
        name=name,
        category=category,
        points=points,
        solved_by_me=solved_by_me,
        solved_by_team=solved_by_team,
        file_count=file_count,
        local_dir_relpath=relpath,
        local_dir_exists=exists,
        cache_synced_at=synced_at,
        cache_is_stale=is_stale,
        cache_origin_label=origin_label,
        cache_team_state=team_state,
        local_dir_status=dir_status,
        local_dir_conflict_id=conflict_id,
    )


def _format_browser_cache_notes(result: OfflineChallengeListResult) -> str:
    """Format localized cache provenance/freshness/team_state notes for browser views."""
    meta = result.cache_meta
    notes: List[str] = []
    if meta is not None:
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
    elif result.cache_notes:
        notes.extend(result.cache_notes)
    if not notes:
        return ""
    sep = f" {glyphs_for_console(console).bullet} "
    return t("offline.cache_prefix", notes=_safe_markup_text(sep.join(notes)))


def _render_list_view(
    page_items: Sequence[Dict[str, Any]],
    *,
    page: int,
    total_pages: int,
    cache_notes_line: str = "",
) -> None:
    from rich.table import Table

    glyphs = glyphs_for_console(console)
    heading_style = THEME_TOKENS["heading"]
    console.print()
    console.print(
        f"[{heading_style}]{glyphs.flag} {t('browse.title')}[/{heading_style}] "
        f"[dim]({t('browse.subtitle', page=page + 1, total_pages=total_pages, shown=len(page_items))})[/dim]"
    )

    table = Table(
        border_style=str(THEME_TOKENS["border_subtle"]),
        header_style=str(THEME_TOKENS["table_header"]),
        show_lines=False,
        expand=False,
    )
    table.add_column(t("browse.col.index"), style=str(THEME_TOKENS["points"]), width=4, justify="right")
    table.add_column(t("browse.col.id"), style=str(THEME_TOKENS["muted"]), width=5, justify="right")
    table.add_column(t("browse.col.name"), style=str(THEME_TOKENS["primary"]), width=26, no_wrap=True)
    table.add_column(t("browse.col.category"), style=str(THEME_TOKENS["accent_secondary"]), width=13)
    table.add_column(t("browse.col.points"), style=str(THEME_TOKENS["points"]), width=6, justify="right")
    table.add_column(t("browse.col.status"), width=15)
    table.add_column(t("browse.col.files"), style=str(THEME_TOKENS["muted"]), width=5, justify="center")

    for idx, ch in enumerate(page_items, start=1):
        ch_id = _safe_markup_text(ch.get("id", "?"))
        name = _safe_markup_text(redact_text(str(ch.get("name", "Unknown"))))
        category = _safe_markup_text(redact_text(str(ch.get("category") or glyphs.dash)))
        raw_val = ch.get("value", 0)
        pts = _safe_markup_text(raw_val if raw_val is not None else 0)
        if ch.get("solved_by_me") is True:
            st_style = THEME_TOKENS["success"]
            st_txt = f"[{st_style}]{glyphs.solved} {t('table.status.solved_by_me')}[/{st_style}]"
        elif ch.get("solved_by_team") is True:
            st_style = THEME_TOKENS["team"]
            st_txt = f"[{st_style}]{glyphs.team_solved} {t('table.status.solved_by_team')}[/{st_style}]"
        else:
            st_style = THEME_TOKENS["error"]
            st_txt = f"[{st_style}]{glyphs.unsolved} {t('table.status.unsolved')}[/{st_style}]"

        files_list = ch.get("files") or []
        f_txt = str(len(files_list)) if files_list else glyphs.dash
        table.add_row(str(idx), ch_id, name, category, pts, st_txt, f_txt)

    console.print(table)
    if cache_notes_line:
        console.print(f"[dim]{cache_notes_line}[/dim]")
    console.print(f"[dim]{t('browse.controls_list', max_idx=len(page_items))}[/dim]")


def _render_detail_view(detail: LocalChallengeDetail) -> None:
    from rich.panel import Panel

    glyphs = glyphs_for_console(console)
    if detail.solved_by_me:
        st_style = THEME_TOKENS["success"]
        st_disp = f"[{st_style}]{glyphs.solved} {t('table.status.solved_by_me')}[/{st_style}]"
    elif detail.solved_by_team:
        st_style = THEME_TOKENS["team"]
        st_disp = f"[{st_style}]{glyphs.team_solved} {t('table.status.solved_by_team')}[/{st_style}]"
    else:
        st_style = THEME_TOKENS["error"]
        st_disp = f"[{st_style}]{glyphs.unsolved} {t('table.status.unsolved')}[/{st_style}]"

    if detail.solved_by_team is True:
        team_disp = t("browse.val.yes")
    elif detail.solved_by_team is False:
        team_disp = t("browse.val.no")
    else:
        team_disp = t("browse.val.unknown")

    if detail.local_dir_status == "id_mismatch" and detail.local_dir_relpath and detail.local_dir_conflict_id is not None:
        local_dir_disp = t(
            "browse.detail.local_id_mismatch",
            relpath=_safe_markup_text(redact_text(detail.local_dir_relpath)),
            other_id=detail.local_dir_conflict_id,
        )
    elif detail.local_dir_status == "unverified" and detail.local_dir_relpath:
        local_dir_disp = t(
            "browse.detail.local_unverified",
            relpath=_safe_markup_text(redact_text(detail.local_dir_relpath)),
        )
    elif detail.local_dir_exists and detail.local_dir_relpath:
        local_dir_disp = t("browse.detail.local_present", relpath=_safe_markup_text(redact_text(detail.local_dir_relpath)))
    else:
        local_dir_disp = t("browse.detail.local_missing")

    if detail.cache_is_stale is True:
        freshness = t("status.val.stale")
    elif detail.cache_is_stale is False:
        freshness = t("status.val.fresh")
    else:
        freshness = t("browse.val.unknown")

    if detail.cache_team_state == "unavailable":
        team_note = t("offline.cache_note.team_unavailable")
    elif detail.cache_team_state == "retained_stale":
        team_note = t("offline.cache_note.team_retained")
    else:
        team_note = ""

    lines = [
        f"[bold]{t('browse.detail.category')}[/bold]        {_safe_markup_text(redact_text(detail.category or glyphs.dash))}",
        f"[bold]{t('browse.detail.points')}[/bold]          {detail.points}",
        f"[bold]{t('browse.detail.status')}[/bold]          {st_disp}",
        f"[bold]{t('browse.detail.team_solved')}[/bold]     {team_disp}"
        + (f" [dim]({_safe_markup_text(team_note)})[/dim]" if team_note else ""),
        f"[bold]{t('browse.detail.files')}[/bold]           {detail.file_count}",
        f"[bold]{t('browse.detail.local_dir')}[/bold]       {local_dir_disp}",
        f"[bold]{t('browse.detail.cache_origin')}[/bold]    {_safe_markup_text(detail.cache_origin_label)}",
        f"[bold]{t('browse.detail.cache_synced')}[/bold]    {_safe_markup_text(detail.cache_synced_at or t('browse.val.unknown'))}",
        f"[bold]{t('browse.detail.cache_freshness')}[/bold] {freshness}",
        "",
        f"[dim]{t('browse.detail.readonly_note')}[/dim]",
    ]

    title_txt = t(
        "browse.detail.title",
        id=detail.challenge_id,
        name=_safe_markup_text(redact_text(detail.name)),
    )
    heading_style = THEME_TOKENS["heading"]
    console.print()
    console.print(
        Panel(
            "\n".join(lines),
            title=f"[{heading_style}]{title_txt}[/{heading_style}]",
            border_style=str(THEME_TOKENS["border"]),
            expand=False,
            padding=(1, 2),
        )
    )
    console.print(f"[dim]{t('browse.controls_subview')}[/dim]")


def _render_categories_view(rows: Sequence[CategoryBreakdownRow]) -> None:
    from rich.table import Table

    table = Table(
        title=f"[{THEME_TOKENS['heading']}]{t('browse.categories.title')}[/{THEME_TOKENS['heading']}]",
        border_style=str(THEME_TOKENS["border_subtle"]),
        header_style=str(THEME_TOKENS["table_header"]),
        show_lines=False,
        expand=False,
    )
    table.add_column(t("browse.categories.col.category"), style=str(THEME_TOKENS["accent_secondary"]), width=18)
    table.add_column(t("browse.categories.col.total"), width=7, justify="right")
    table.add_column(t("browse.categories.col.solved"), style=str(THEME_TOKENS["success"]), width=7, justify="right")
    table.add_column(t("browse.categories.col.team"), style=str(THEME_TOKENS["team"]), width=7, justify="right")
    table.add_column(t("browse.categories.col.remaining"), style=str(THEME_TOKENS["error"]), width=10, justify="right")
    table.add_column(t("browse.categories.col.points"), style=str(THEME_TOKENS["points"]), width=8, justify="right")

    for row in rows:
        table.add_row(
            _safe_markup_text(redact_text(row.category)),
            str(row.total),
            str(row.solved),
            str(row.team_solved),
            str(row.remaining),
            str(row.points),
        )

    console.print()
    console.print(table)
    console.print(f"[dim]{t('browse.controls_subview')}[/dim]")


def _validate_browser_input(raw: str, max_chars: int) -> Optional[str]:
    stripped = raw.rstrip("\r\n")
    if len(stripped) > max_chars:
        return None
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in stripped):
        return None
    return stripped.strip()


def run_interactive_browser(
    result: OfflineChallengeListResult,
    *,
    workspace_root: Path,
    limits: Optional[BrowserLimits] = None,
    input_fn: Optional[Callable[[str], str]] = None,
    is_tty: Optional[bool] = None,
) -> int:
    """Run a bounded, read-only interactive browser over cached challenges.

    Returns 0 on normal exit/EOF, 1 on non-TTY refusal or safety limit, 130 on Ctrl-C.
    """
    try:
        active_limits = limits or BrowserLimits()
        tty_ok = is_interactive_terminal() if is_tty is None else bool(is_tty)
        if not tty_ok:
            render_error(t("browse.non_tty_title"), t("browse.non_tty_detail"))
            return 1

        all_challenges = list(result.challenges)
        if len(all_challenges) > active_limits.max_browsable_records:
            browsable = all_challenges[: active_limits.max_browsable_records]
            render_warning(
                t("alert.warning"),
                t("browse.truncated_notice", shown=len(browsable), total=len(all_challenges)),
            )
        else:
            browsable = all_challenges

        if not browsable:
            render_info(t("table.empty_title"), t("table.empty_detail"))
            return 0

        read_input = input_fn if input_fn is not None else input
        page_size = active_limits.page_size
        total_pages = max(1, (len(browsable) + page_size - 1) // page_size)
        page = 0
        view = "list"  # "list" | "detail" | "categories"
        selected_idx = 0
        invalid_attempts = 0
        turns = 0
        cache_notes_line = _format_browser_cache_notes(result)

        categories_rows = compute_local_category_breakdown(browsable)

        while turns < active_limits.max_session_turns:
            turns += 1
            start = page * page_size
            page_items = browsable[start : start + page_size]

            if view == "list":
                _render_list_view(
                    page_items,
                    page=page,
                    total_pages=total_pages,
                    cache_notes_line=cache_notes_line,
                )
            elif view == "detail":
                detail = build_local_challenge_detail(
                    browsable[selected_idx],
                    workspace_root=workspace_root,
                    result=result,
                )
                _render_detail_view(detail)
            else:
                _render_categories_view(categories_rows)

            try:
                raw_choice = read_input(f"{t('browse.prompt')}: ")
            except EOFError:
                render_info(t("alert.info"), t("browse.eof_cancelled"))
                return 0

            cleaned = _validate_browser_input(raw_choice, active_limits.max_input_chars)
            if cleaned is None:
                invalid_attempts += 1
                console.print(f"[{THEME_TOKENS['warning']}]{t('browse.invalid_control')}[/{THEME_TOKENS['warning']}]")
                if invalid_attempts >= active_limits.max_invalid_attempts:
                    render_warning(t("browse.session_limit_title"), t("browse.session_limit_detail"))
                    return 1
                continue

            cmd = cleaned.lower()
            if cmd in ("q", "quit"):
                render_info(t("alert.info"), t("browse.closed_info"))
                return 0

            if view in ("detail", "categories"):
                if cmd in ("", "b", "back"):
                    view = "list"
                    invalid_attempts = 0
                    continue
                invalid_attempts += 1
                safe_choice = _safe_markup_text(strip_control_chars(redact_text(cleaned)))
                console.print(
                    f"[{THEME_TOKENS['warning']}]{t('browse.invalid_subview', choice=safe_choice)}[/{THEME_TOKENS['warning']}]"
                )
                if invalid_attempts >= active_limits.max_invalid_attempts:
                    render_warning(t("browse.session_limit_title"), t("browse.session_limit_detail"))
                    return 1
                continue

            # List view navigation
            if cmd in ("c", "cat", "categories"):
                view = "categories"
                invalid_attempts = 0
                continue
            if cmd in ("n", "next"):
                if page + 1 < total_pages:
                    page += 1
                invalid_attempts = 0
                continue
            if cmd in ("p", "prev", "previous"):
                if page > 0:
                    page -= 1
                invalid_attempts = 0
                continue
            if cleaned.isascii() and cleaned.isdigit():
                choice_num = int(cleaned)
                if 1 <= choice_num <= len(page_items):
                    selected_idx = start + (choice_num - 1)
                    view = "detail"
                    invalid_attempts = 0
                    continue

            invalid_attempts += 1
            safe_choice = _safe_markup_text(strip_control_chars(redact_text(cleaned)))
            console.print(
                f"[{THEME_TOKENS['warning']}]"
                f"{t('browse.invalid_selection', choice=safe_choice, max_idx=len(page_items))}"
                f"[/{THEME_TOKENS['warning']}]"
            )
            if invalid_attempts >= active_limits.max_invalid_attempts:
                render_warning(t("browse.session_limit_title"), t("browse.session_limit_detail"))
                return 1
    except KeyboardInterrupt:
        console.print()
        render_warning(t("alert.warning"), t("browse.interrupted"))
        return 130

    render_warning(t("browse.session_limit_title"), t("browse.session_limit_detail"))
    return 1
