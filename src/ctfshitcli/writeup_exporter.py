"""
Writeup Exporter Module (v3.0)
Automates the generation of a comprehensive Markdown writeup for all solved
challenges in a CTF workspace with bounded discovery, safe regular-file
reads, strict metadata validation, output-path protection, and atomic writes.

Note: User-authored README.md, solve.py, and notes.txt files may themselves
contain secrets; local Markdown export does not guarantee secret-free output
and performs zero network requests.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import re
import stat
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from ctfshitcli.security import (
    ensure_contained_path,
    read_safe_json_at_fd,
    read_safe_json_file,
    redact_text,
    supports_dir_fd,
    write_text_file_safe_atomic,
)

logger = logging.getLogger(__name__)

CHALLENGE_META_FILENAME = ".challenge.json"
MAX_META_JSON_BYTES = 1 * 1024 * 1024

_PROTECTED_WORKSPACE_FILENAMES = frozenset(
    {
        ".ctf_config.json",
        ".challenge.json",
        "flags.csv",
        "flag.txt",
        "attempts.json",
        "ctf_cache.db",
        "ctf_cache.db-wal",
        "ctf_cache.db-shm",
        "ctf_cache.db-journal",
    }
)


@dataclass(frozen=True)
class WriteupExportLimits:
    """Finite resource boundaries enforced during writeup discovery, reading, and export."""

    max_visited_entries: int = 5_000
    max_traversal_depth: int = 16
    max_discovered_metadata_files: int = 1_000
    max_solved_challenges: int = 500
    max_meta_bytes: int = MAX_META_JSON_BYTES
    max_source_file_bytes: int = 256 * 1024
    max_aggregate_source_bytes: int = 8 * 1024 * 1024
    max_output_bytes: int = 10 * 1024 * 1024

    def __post_init__(self) -> None:
        for name in (
            "max_visited_entries",
            "max_traversal_depth",
            "max_discovered_metadata_files",
            "max_solved_challenges",
            "max_meta_bytes",
            "max_source_file_bytes",
            "max_aggregate_source_bytes",
            "max_output_bytes",
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")


@dataclass(frozen=True)
class WriteupExportResult:
    """Structured result for bounded writeup export."""

    success: bool
    exported_count: int
    category_stats: Dict[str, int]
    status: str  # "ok" | "no_solved" | "limit_exceeded" | "invalid_output" | "invalid_workspace" | "write_failed"
    error: Optional[str] = None
    warnings: Tuple[str, ...] = ()
    skipped_metadata_errors: int = 0
    unreadable_sources: int = 0


class _ExportLimitExceeded(Exception):
    """Raised internally when a WriteupExportLimits boundary is reached."""


def _is_protected_output_filename(name: str) -> bool:
    lower = name.lower()
    if lower in _PROTECTED_WORKSPACE_FILENAMES:
        return True
    if lower == ".env" or lower.startswith(".env."):
        return True
    return False


def _validate_workspace_root(workspace_root: Path) -> Path:
    if not os.path.lexists(workspace_root):
        raise ValueError(f"Workspace root does not exist: {workspace_root}")
    st = os.lstat(workspace_root)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Refusing symlink or non-directory workspace root: {workspace_root}")
    return workspace_root.resolve()


def _open_contained_dir_fd(root_resolved: Path, target_dir: Path) -> int:
    """Open `target_dir` inside `root_resolved` via `dir_fd` + `O_NOFOLLOW | O_DIRECTORY`."""
    rel = target_dir.relative_to(root_resolved)
    o_dir = getattr(os, "O_DIRECTORY")
    o_nofollow = getattr(os, "O_NOFOLLOW")
    cur_fd = os.open(root_resolved, os.O_RDONLY | o_dir | o_nofollow)
    try:
        for seg in rel.parts:
            try:
                next_fd = os.open(seg, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(f"Refusing symlink or non-directory component: {seg}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _read_regular_utf8_from_fd(fd: int, label: object, max_bytes: int) -> Tuple[str, int]:
    """Read bounded UTF-8 text from an open regular file descriptor, rejecting hardlinks/specials."""
    fd_open = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file: {label}")
        if st.st_nlink > 1:
            raise ValueError(f"Refusing hardlinked file: {label}")
        if st.st_size > max_bytes:
            raise _ExportLimitExceeded(
                f"Source file exceeds byte limit ({st.st_size} > {max_bytes} bytes): {label}"
            )
        with os.fdopen(fd, "rb") as handle:
            fd_open = False
            raw_bytes = handle.read(max_bytes + 1)
    finally:
        if fd_open:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw_bytes) > max_bytes:
        raise _ExportLimitExceeded(
            f"Source file exceeds byte limit ({max_bytes} bytes): {label}"
        )
    try:
        return raw_bytes.decode("utf-8").strip(), len(raw_bytes)
    except UnicodeDecodeError as exc:
        raise ValueError(f"File is not valid UTF-8: {label}") from exc


def _read_source_file_at_dir_fd(
    dir_fd: int,
    filename: str,
    *,
    max_bytes: int,
) -> Tuple[Optional[str], int, Optional[str]]:
    """Read a regular source file inside an already-validated `dir_fd`."""
    if not filename or "/" in filename or "\\" in filename or filename in (".", ".."):
        return None, 0, f"Invalid source filename: {filename!r}"
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(filename, os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, 0, None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, 0, f"Refusing symlink file: {filename}"
        if exc.errno in (errno.EISDIR, errno.ENXIO):
            return None, 0, f"Refusing non-regular file: {filename}"
        return None, 0, str(exc)
    try:
        content, raw_len = _read_regular_utf8_from_fd(fd, filename, max_bytes)
        return content, raw_len, None
    except (OSError, ValueError) as exc:
        return None, 0, str(exc)


def _read_source_file_bounded(
    root_resolved: Path,
    ch_dir: Path,
    filename: str,
    *,
    max_bytes: int,
) -> Tuple[Optional[str], int, Optional[str]]:
    """
    Read a regular source file (`README.md`, `solve.py`, `notes.txt`) inside `ch_dir`.

    Returns:
        `(content_or_none, raw_byte_len, error_reason_or_none)`
        - Missing file -> `(None, 0, None)`
        - Unreadable/rejected -> `(None, 0, reason)`
        - Oversized -> raises `_ExportLimitExceeded`
    """
    if not filename or "/" in filename or "\\" in filename or filename in (".", ".."):
        return None, 0, f"Invalid source filename: {filename!r}"
    target_path = ch_dir / filename
    try:
        ensure_contained_path(root_resolved, ch_dir, allow_equal=False)
    except (OSError, RuntimeError, ValueError) as exc:
        return None, 0, str(exc)

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    if supports_dir_fd():
        try:
            dir_fd = _open_contained_dir_fd(root_resolved, ch_dir)
        except (OSError, ValueError) as exc:
            return None, 0, str(exc)
        try:
            return _read_source_file_at_dir_fd(dir_fd, filename, max_bytes=max_bytes)
        finally:
            os.close(dir_fd)

    if not os.path.lexists(target_path):
        return None, 0, None
    st_link = os.lstat(target_path)
    if stat.S_ISLNK(st_link.st_mode):
        return None, 0, f"Refusing symlink file: {filename}"
    if not stat.S_ISREG(st_link.st_mode):
        return None, 0, f"Refusing non-regular file: {filename}"
    if st_link.st_nlink > 1:
        return None, 0, f"Refusing hardlinked file: {filename}"
    try:
        fd = os.open(target_path, os.O_RDONLY | o_nofollow | o_nonblock)
    except FileNotFoundError:
        return None, 0, None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, 0, f"Refusing symlink file: {filename}"
        if exc.errno in (errno.EISDIR, errno.ENXIO):
            return None, 0, f"Refusing non-regular file: {filename}"
        return None, 0, str(exc)
    try:
        content, raw_len = _read_regular_utf8_from_fd(fd, filename, max_bytes)
        return content, raw_len, None
    except (OSError, ValueError) as exc:
        return None, 0, str(exc)


def _read_metadata_safe(root_resolved: Path, ch_dir: Path, max_bytes: int) -> Any:
    meta_path = ch_dir / CHALLENGE_META_FILENAME
    if supports_dir_fd():
        try:
            rel = ch_dir.relative_to(root_resolved)
            if not rel.parts:
                raise ValueError(f"Target path must be a child inside workspace root {root_resolved}")
        except ValueError as exc:
            raise ValueError(f"Refusing unsafe metadata directory {ch_dir}: {exc}") from exc
        dir_fd = _open_contained_dir_fd(root_resolved, ch_dir)
        try:
            st = os.stat(CHALLENGE_META_FILENAME, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                raise ValueError(f"Refusing hardlinked metadata file: {meta_path}")
            return read_safe_json_at_fd(dir_fd, CHALLENGE_META_FILENAME, max_bytes=max_bytes)
        finally:
            os.close(dir_fd)

    try:
        ensure_contained_path(root_resolved, ch_dir, allow_equal=False)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Refusing unsafe metadata directory {ch_dir}: {exc}") from exc

    st_link = os.lstat(meta_path)
    if stat.S_ISLNK(st_link.st_mode) or not stat.S_ISREG(st_link.st_mode):
        raise ValueError(f"Refusing unsafe metadata file: {meta_path}")
    if st_link.st_nlink > 1:
        raise ValueError(f"Refusing hardlinked metadata file: {meta_path}")
    return read_safe_json_file(meta_path, max_bytes=max_bytes)


def _parse_solved_metadata(meta: Any, meta_path: Path) -> Optional[Dict[str, Any]]:
    """Validate `.challenge.json` field types and return normalized dict if solved."""
    if not isinstance(meta, dict):
        raise ValueError(f"Invalid metadata in {meta_path}: expected JSON object")

    raw_solved = meta.get("solved")
    if raw_solved is not None and not isinstance(raw_solved, bool):
        raise ValueError(f"Invalid 'solved' field type in {meta_path}")

    raw_flag = meta.get("flag")
    if raw_flag is not None and not isinstance(raw_flag, str):
        raise ValueError(f"Invalid 'flag' field type in {meta_path}")
    if isinstance(raw_flag, str):
        try:
            raw_flag.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"Invalid UTF-8 surrogate in 'flag' field in {meta_path}") from exc

    raw_name = meta.get("name")
    if raw_name is not None and not isinstance(raw_name, str):
        raise ValueError(f"Invalid 'name' field type in {meta_path}")
    if isinstance(raw_name, str):
        try:
            raw_name.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"Invalid UTF-8 surrogate in 'name' field in {meta_path}") from exc

    raw_cat = meta.get("category")
    if raw_cat is not None and not isinstance(raw_cat, str):
        raise ValueError(f"Invalid 'category' field type in {meta_path}")
    if isinstance(raw_cat, str):
        try:
            raw_cat.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"Invalid UTF-8 surrogate in 'category' field in {meta_path}") from exc

    is_solved = (raw_solved is True) or (isinstance(raw_flag, str) and bool(raw_flag.strip()))
    if not is_solved:
        return None

    return {
        "name": raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else meta_path.parent.name,
        "category": raw_cat.strip() if isinstance(raw_cat, str) and raw_cat.strip() else "Uncategorized",
    }


def _safe_code_fence(code: str, lang: str) -> List[str]:
    """Choose a Markdown backtick fence longer than any backtick run in `code`."""
    runs = [len(m.group(0)) for m in re.finditer(r"`+", code)]
    fence_len = max(3, (max(runs) + 1) if runs else 3)
    fence = "`" * fence_len
    return [f"{fence}{lang}", code, f"{fence}\n"]


def _validate_output_destination(
    output_file: Path,
    selected_dirs: List[Path],
    *,
    workspace_root_resolved: Optional[Path] = None,
    dirs_already_resolved: bool = False,
) -> Optional[str]:
    """Validate `output_file` is safe and does not collide with protected files or selected inputs."""
    if _is_protected_output_filename(output_file.name):
        return f"Refusing to overwrite protected workspace file: {output_file.name}"

    if os.path.lexists(output_file):
        st = os.lstat(output_file)
        if stat.S_ISLNK(st.st_mode):
            return f"Refusing symlink output destination: {output_file}"
        if not stat.S_ISREG(st.st_mode):
            return f"Refusing non-regular output destination: {output_file}"
        out_id: Optional[Tuple[int, int]] = (st.st_dev, st.st_ino)
    else:
        out_id = None

    try:
        out_resolved = output_file.resolve()
    except (OSError, RuntimeError) as exc:
        return f"Refusing unresolvable output destination ({output_file}): {redact_text(str(exc))}"
    protected_names = (CHALLENGE_META_FILENAME, "README.md", "solve.py", "notes.txt", "challenge.txt")
    out_parent_resolved = out_resolved.parent
    out_name = out_resolved.name
    for ch_dir in selected_dirs:
        ch_resolved = ch_dir if dirs_already_resolved else ch_dir.resolve()
        if out_resolved == ch_resolved:
            return f"Output destination collides with challenge directory: {output_file}"
        if out_parent_resolved == ch_resolved and out_name in protected_names:
            return f"Output destination collides with input source file: {ch_dir / out_name}"
        if out_id is not None:
            for src_name in protected_names:
                src_path = ch_dir / src_name
                if os.path.lexists(src_path):
                    try:
                        st_src = os.lstat(src_path)
                        if (st_src.st_dev, st_src.st_ino) == out_id:
                            return f"Output destination shares inode with input source file: {src_path}"
                    except OSError:
                        pass

    # Also check parent path components for symlinks (inside workspace) and dirness
    output_abs = Path(os.path.abspath(output_file))
    ws_abs = Path(os.path.abspath(workspace_root_resolved)) if workspace_root_resolved is not None else None
    for parent in reversed(output_abs.parents):
        if os.path.lexists(parent):
            inside_ws = (
                (workspace_root_resolved is not None and workspace_root_resolved in parent.parents)
                or (ws_abs is not None and ws_abs in parent.parents)
            )
            if inside_ws:
                st_p = os.lstat(parent)
                if stat.S_ISLNK(st_p.st_mode):
                    return f"Output parent is a symlink inside workspace: {parent}"
                if not stat.S_ISDIR(st_p.st_mode):
                    return f"Output parent is not a directory: {parent}"
            else:
                try:
                    st_p = os.stat(parent)
                except OSError as exc:
                    return f"Output parent is inaccessible ({parent}): {redact_text(str(exc))}"
                if not stat.S_ISDIR(st_p.st_mode):
                    return f"Output parent is not a directory: {parent}"
    return None


def export_writeups_detailed(
    workspace_root: Path,
    output_file: Path,
    *,
    limits: Optional[WriteupExportLimits] = None,
) -> WriteupExportResult:
    """
    Boundedly discover, validate, read, and atomically export solved challenges
    into a Markdown file, returning a detailed `WriteupExportResult`.
    """
    active_limits = limits or WriteupExportLimits()
    workspace_root = Path(workspace_root)
    output_file = Path(output_file)

    try:
        root_resolved = _validate_workspace_root(workspace_root)
    except (OSError, ValueError) as exc:
        msg = redact_text(str(exc))
        logger.error("Invalid writeup workspace root: %s", msg)
        return WriteupExportResult(False, 0, {}, "invalid_workspace", error=msg)

    warnings: List[str] = []
    skipped_meta_errors = 0
    unreadable_sources = 0
    visited_entries = 0
    discovered_meta = 0
    solved_challenges: List[Dict[str, Any]] = []

    # Bounded iterative DFS using os.scandir() (never rglob / never follows symlink dirs)
    stack: List[Tuple[Path, int]] = [(root_resolved, 0)]
    seen_dir_ids: Set[Tuple[int, int]] = set()

    try:
        while stack:
            cur_dir, depth = stack.pop()
            try:
                st_cur = os.lstat(cur_dir)
            except OSError as exc:
                warnings.append(f"Could not stat directory {cur_dir.name}: {redact_text(str(exc))}")
                continue
            dir_id = (st_cur.st_dev, st_cur.st_ino)
            if dir_id in seen_dir_ids:
                continue
            seen_dir_ids.add(dir_id)

            sub_dirs: List[Path] = []
            try:
                with os.scandir(cur_dir) as it:
                    entries = []
                    for entry in it:
                        visited_entries += 1
                        if visited_entries > active_limits.max_visited_entries:
                            raise _ExportLimitExceeded(
                                f"Workspace traversal exceeded max_visited_entries ({active_limits.max_visited_entries})."
                            )
                        entries.append(entry)
            except OSError as exc:
                warnings.append(f"Could not scan directory {cur_dir.name}: {redact_text(str(exc))}")
                continue

            entries.sort(key=lambda e: e.name)
            for entry in entries:
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if depth + 1 > active_limits.max_traversal_depth:
                            raise _ExportLimitExceeded(
                                f"Workspace traversal exceeded max_traversal_depth ({active_limits.max_traversal_depth})."
                            )
                        sub_dirs.append(Path(entry.path))
                    elif entry.name == CHALLENGE_META_FILENAME:
                        discovered_meta += 1
                        if discovered_meta > active_limits.max_discovered_metadata_files:
                            raise _ExportLimitExceeded(
                                f"Discovered metadata files exceeded limit ({active_limits.max_discovered_metadata_files})."
                            )
                        meta_path = Path(entry.path)
                        try:
                            meta = _read_metadata_safe(root_resolved, cur_dir, active_limits.max_meta_bytes)
                            parsed = _parse_solved_metadata(meta, meta_path)
                        except (json.JSONDecodeError, OSError, ValueError) as exc:
                            skipped_meta_errors += 1
                            warn_msg = f"Could not read metadata {meta_path}: {redact_text(str(exc))}"
                            logger.warning(warn_msg)
                            warnings.append(warn_msg)
                            continue
                        if parsed is not None:
                            if len(solved_challenges) >= active_limits.max_solved_challenges:
                                raise _ExportLimitExceeded(
                                    f"Solved challenge count exceeded limit ({active_limits.max_solved_challenges})."
                                )
                            parsed["_dir"] = cur_dir
                            parsed["_rel"] = str(cur_dir.relative_to(root_resolved))
                            solved_challenges.append(parsed)
                except OSError as exc:
                    warnings.append(f"Skipped entry {entry.name}: {redact_text(str(exc))}")

            for sub in reversed(sub_dirs):
                stack.append((sub, depth + 1))
    except _ExportLimitExceeded as exc:
        msg = str(exc)
        logger.error("Writeup export aborted: %s", msg)
        return WriteupExportResult(
            False,
            0,
            {},
            "limit_exceeded",
            error=msg,
            warnings=tuple(warnings),
            skipped_metadata_errors=skipped_meta_errors,
            unreadable_sources=unreadable_sources,
        )

    if not solved_challenges:
        logger.info("No solved challenges found to export.")
        return WriteupExportResult(
            False,
            0,
            {},
            "no_solved",
            error="No solved challenges found to export.",
            warnings=tuple(warnings),
            skipped_metadata_errors=skipped_meta_errors,
            unreadable_sources=unreadable_sources,
        )

    out_err = _validate_output_destination(
        output_file,
        [ch["_dir"] for ch in solved_challenges],
        workspace_root_resolved=root_resolved,
        dirs_already_resolved=True,
    )
    if out_err is not None:
        logger.error("Writeup export output rejected: %s", out_err)
        return WriteupExportResult(
            False,
            0,
            {},
            "invalid_output",
            error=out_err,
            warnings=tuple(warnings),
            skipped_metadata_errors=skipped_meta_errors,
            unreadable_sources=unreadable_sources,
        )

    # Group by category and sort deterministically
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ch in solved_challenges:
        cat = str(ch["category"]).title()
        grouped[cat].append(ch)

    sorted_categories = sorted(grouped.keys())
    for cat in sorted_categories:
        grouped[cat].sort(key=lambda x: (str(x["name"]).lower(), str(x["_rel"])))

    lines: List[str] = []
    total_output_bytes = 0
    aggregate_source_bytes = 0

    def _append_line(segment: str) -> None:
        nonlocal total_output_bytes
        add_bytes = len(segment.encode("utf-8")) + (1 if lines else 0)
        if total_output_bytes + add_bytes > active_limits.max_output_bytes:
            raise _ExportLimitExceeded(
                f"Writeup output exceeded max_output_bytes ({active_limits.max_output_bytes} bytes)."
            )
        total_output_bytes += add_bytes
        lines.append(segment)

    def _charge_source_bytes(raw_len: int, label: str) -> None:
        nonlocal aggregate_source_bytes
        if aggregate_source_bytes + raw_len > active_limits.max_aggregate_source_bytes:
            raise _ExportLimitExceeded(
                f"Aggregate source bytes exceeded max_aggregate_source_bytes "
                f"({active_limits.max_aggregate_source_bytes} bytes) at {label}."
            )
        aggregate_source_bytes += raw_len

    total_exported = 0
    stats: Dict[str, int] = {}

    try:
        _append_line("# CTF Writeups")
        _append_line(f"\n*Generated automatically on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*")
        _append_line("\n---")

        for cat in sorted_categories:
            challenges = grouped[cat]
            stats[cat] = len(challenges)
            _append_line(f"\n## {cat}\n")

            for ch in challenges:
                name = str(ch["name"]).replace("-", " ").replace("_", " ").title()
                ch_dir: Path = ch["_dir"]
                _append_line(f"### {name}\n")

                if supports_dir_fd():
                    try:
                        dir_fd = _open_contained_dir_fd(root_resolved, ch_dir)
                    except (OSError, ValueError) as exc:
                        unreadable_sources += 1
                        err_str = str(exc)
                        warn_msg = f"Unreadable README.md in {ch['_rel']}: {err_str}"
                        logger.warning(warn_msg)
                        warnings.append(warn_msg)
                        _append_line(f"*README.md could not be exported ({redact_text(err_str)}).*\n")
                        _append_line("---\n")
                        total_exported += 1
                        continue
                    try:
                        readme_content, readme_len, readme_err = _read_source_file_at_dir_fd(
                            dir_fd,
                            "README.md",
                            max_bytes=active_limits.max_source_file_bytes,
                        )
                        if readme_err is not None:
                            unreadable_sources += 1
                            warn_msg = f"Unreadable README.md in {ch['_rel']}: {readme_err}"
                            logger.warning(warn_msg)
                            warnings.append(warn_msg)
                            _append_line(f"*README.md could not be exported ({redact_text(readme_err)}).*\n")
                        else:
                            if readme_len > 0:
                                _charge_source_bytes(readme_len, f"{ch['_rel']}/README.md")
                            if readme_content:
                                _append_line(readme_content)
                                _append_line("\n")
                            else:
                                _append_line("*No README.md found.*\n")

                        code, code_len, code_err = _read_source_file_at_dir_fd(
                            dir_fd,
                            "solve.py",
                            max_bytes=active_limits.max_source_file_bytes,
                        )
                        if code_err is not None:
                            unreadable_sources += 1
                            warn_msg = f"Unreadable solve.py in {ch['_rel']}: {code_err}"
                            logger.warning(warn_msg)
                            warnings.append(warn_msg)
                            _append_line(f"*solve.py could not be exported ({redact_text(code_err)}).*\n")
                        elif code_len > 0 or code is not None:
                            if code_len > 0:
                                _charge_source_bytes(code_len, f"{ch['_rel']}/solve.py")
                            if code:
                                _append_line("#### Solution Script (`solve.py`)")
                                for fence_line in _safe_code_fence(code, "python"):
                                    _append_line(fence_line)
                        else:
                            notes, notes_len, notes_err = _read_source_file_at_dir_fd(
                                dir_fd,
                                "notes.txt",
                                max_bytes=active_limits.max_source_file_bytes,
                            )
                            if notes_err is not None:
                                unreadable_sources += 1
                                warn_msg = f"Unreadable notes.txt in {ch['_rel']}: {notes_err}"
                                logger.warning(warn_msg)
                                warnings.append(warn_msg)
                                _append_line(f"*notes.txt could not be exported ({redact_text(notes_err)}).*\n")
                            else:
                                if notes_len > 0:
                                    _charge_source_bytes(notes_len, f"{ch['_rel']}/notes.txt")
                                if notes:
                                    _append_line("#### Notes (`notes.txt`)")
                                    for fence_line in _safe_code_fence(notes, "text"):
                                        _append_line(fence_line)
                    finally:
                        os.close(dir_fd)
                else:
                    readme_content, readme_len, readme_err = _read_source_file_bounded(
                        root_resolved,
                        ch_dir,
                        "README.md",
                        max_bytes=active_limits.max_source_file_bytes,
                    )
                    if readme_err is not None:
                        unreadable_sources += 1
                        warn_msg = f"Unreadable README.md in {ch['_rel']}: {readme_err}"
                        logger.warning(warn_msg)
                        warnings.append(warn_msg)
                        _append_line(f"*README.md could not be exported ({redact_text(readme_err)}).*\n")
                    else:
                        if readme_len > 0:
                            _charge_source_bytes(readme_len, f"{ch['_rel']}/README.md")
                        if readme_content:
                            _append_line(readme_content)
                            _append_line("\n")
                        else:
                            _append_line("*No README.md found.*\n")

                    solve_path = ch_dir / "solve.py"
                    notes_path = ch_dir / "notes.txt"
                    if os.path.lexists(solve_path):
                        code, code_len, code_err = _read_source_file_bounded(
                            root_resolved,
                            ch_dir,
                            "solve.py",
                            max_bytes=active_limits.max_source_file_bytes,
                        )
                        if code_err is not None:
                            unreadable_sources += 1
                            warn_msg = f"Unreadable solve.py in {ch['_rel']}: {code_err}"
                            logger.warning(warn_msg)
                            warnings.append(warn_msg)
                            _append_line(f"*solve.py could not be exported ({redact_text(code_err)}).*\n")
                        else:
                            if code_len > 0:
                                _charge_source_bytes(code_len, f"{ch['_rel']}/solve.py")
                            if code:
                                _append_line("#### Solution Script (`solve.py`)")
                                for fence_line in _safe_code_fence(code, "python"):
                                    _append_line(fence_line)
                    elif os.path.lexists(notes_path):
                        notes, notes_len, notes_err = _read_source_file_bounded(
                            root_resolved,
                            ch_dir,
                            "notes.txt",
                            max_bytes=active_limits.max_source_file_bytes,
                        )
                        if notes_err is not None:
                            unreadable_sources += 1
                            warn_msg = f"Unreadable notes.txt in {ch['_rel']}: {notes_err}"
                            logger.warning(warn_msg)
                            warnings.append(warn_msg)
                            _append_line(f"*notes.txt could not be exported ({redact_text(notes_err)}).*\n")
                        else:
                            if notes_len > 0:
                                _charge_source_bytes(notes_len, f"{ch['_rel']}/notes.txt")
                            if notes:
                                _append_line("#### Notes (`notes.txt`)")
                                for fence_line in _safe_code_fence(notes, "text"):
                                    _append_line(fence_line)

                _append_line("---\n")
                total_exported += 1
    except _ExportLimitExceeded as exc:
        msg = str(exc)
        logger.error("Writeup export aborted: %s", msg)
        return WriteupExportResult(
            False,
            0,
            {},
            "limit_exceeded",
            error=msg,
            warnings=tuple(warnings),
            skipped_metadata_errors=skipped_meta_errors,
            unreadable_sources=unreadable_sources,
        )

    rendered = "\n".join(lines)
    try:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        write_text_file_safe_atomic(output_file, rendered, mode=0o600, preserve_existing_mode=False)
        logger.info("Successfully exported %d writeups to %s", total_exported, output_file)
        return WriteupExportResult(
            True,
            total_exported,
            dict(stats),
            "ok",
            warnings=tuple(warnings),
            skipped_metadata_errors=skipped_meta_errors,
            unreadable_sources=unreadable_sources,
        )
    except (OSError, ValueError) as exc:
        msg = redact_text(str(exc))
        logger.error("Failed to write export file to %s: %s", output_file, msg)
        return WriteupExportResult(
            False,
            0,
            {},
            "write_failed",
            error=msg,
            warnings=tuple(warnings),
            skipped_metadata_errors=skipped_meta_errors,
            unreadable_sources=unreadable_sources,
        )


def export_writeups(
    workspace_root: Path,
    output_file: Path,
    *,
    limits: Optional[WriteupExportLimits] = None,
) -> Tuple[bool, int, Dict[str, int]]:
    """
    Export solved challenges into a single Markdown writeup file.

    Returns:
        (success_bool, total_exported, category_stats_dict)
    """
    res = export_writeups_detailed(workspace_root, output_file, limits=limits)
    return res.success, res.exported_count, dict(res.category_stats)
