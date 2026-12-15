"""Read-only local workspace status application service (`ctf status`)."""

from __future__ import annotations

import errno
import json
import os
import stat
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from ctfshitcli.exceptions import (
    CacheCorruptError,
    CacheIdentityMismatchError,
    CacheLockedError,
    CacheResourceLimitError,
    CacheValidationError,
    OfflineCacheError,
    WorkspaceConfigError,
)
from ctfshitcli.models import (
    CachedCategoryCount,
    LocalCategoryCount,
    WorkspaceStatusLimits,
    WorkspaceStatusReport,
)
from ctfshitcli.security import (
    ensure_contained_path,
    parse_http_origin,
    read_safe_json_at_fd,
    read_safe_json_file,
    redact_text,
    supports_dir_fd,
)
from ctfshitcli.services.diagnostics import (
    probe_workspace_root,
    validate_env_config_values,
    validate_workspace_config_dict,
)
from ctfshitcli.workspace_manager import (
    CHALLENGE_META_FILENAME,
    MAX_CONFIG_JSON_BYTES,
    WORKSPACE_CONFIG_FILENAME,
)

if TYPE_CHECKING:
    from ctfshitcli.offline_cache import CacheLimits

_SKIP_SCAN_DIRS = frozenset({".git", "__pycache__"})
_MAX_METADATA_WARNINGS = 5


def _validate_utf8_str(value: Any, field_name: str, meta_label: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Invalid '{field_name}' field type in {meta_label}")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid UTF-8 surrogate in '{field_name}' in {meta_label}") from exc
    return value.strip() or None


def _parse_local_challenge_meta(
    meta: Any,
    meta_label: str,
    fallback_category: str,
) -> Tuple[str, bool, Optional[int], Optional[str]]:
    """Validate `.challenge.json` and return `(category, is_solved, cid, name)` without retaining flag."""
    if not isinstance(meta, dict):
        raise ValueError(f"Invalid metadata in {meta_label}: expected JSON object")

    raw_solved = meta.get("solved")
    if raw_solved is not None and not isinstance(raw_solved, bool):
        raise ValueError(f"Invalid 'solved' field type in {meta_label}")

    raw_flag = meta.get("flag")
    if raw_flag is not None and not isinstance(raw_flag, str):
        raise ValueError(f"Invalid 'flag' field type in {meta_label}")
    if isinstance(raw_flag, str):
        try:
            raw_flag.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"Invalid UTF-8 surrogate in 'flag' in {meta_label}") from exc

    is_solved = (raw_solved is True) or (isinstance(raw_flag, str) and bool(raw_flag.strip()))
    # Never retain or return raw_flag beyond this boolean check.
    del raw_flag

    name = _validate_utf8_str(meta.get("name"), "name", meta_label)
    category = _validate_utf8_str(meta.get("category"), "category", meta_label) or fallback_category

    raw_id = meta.get("id")
    cid: Optional[int] = None
    if isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id > 0:
        cid = raw_id
    elif isinstance(raw_id, str) and raw_id.strip().isascii() and raw_id.strip().isdigit():
        parsed = int(raw_id.strip())
        if parsed > 0:
            cid = parsed

    return category, is_solved, cid, name


def _read_challenge_meta_posix(
    root_fd: int,
    rel_parts: Tuple[str, ...],
    max_bytes: int,
    label: str,
) -> Any:
    o_dir = getattr(os, "O_DIRECTORY")
    o_nofollow = getattr(os, "O_NOFOLLOW")
    cur_fd = os.dup(root_fd)
    try:
        for seg in rel_parts:
            try:
                next_fd = os.open(seg, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(f"Refusing symlink or non-directory component: {seg}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        st = os.stat(CHALLENGE_META_FILENAME, dir_fd=cur_fd, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing symlink or non-regular metadata file: {label}")
        if st.st_nlink > 1:
            raise ValueError(f"Refusing hardlinked metadata file: {label}")
        return read_safe_json_at_fd(cur_fd, CHALLENGE_META_FILENAME, max_bytes=max_bytes)
    finally:
        os.close(cur_fd)


def _read_challenge_meta_fallback(
    root_resolved: Path,
    ch_dir: Path,
    max_bytes: int,
    label: str,
) -> Any:
    ensure_contained_path(root_resolved, ch_dir, allow_equal=False)
    meta_path = ch_dir / CHALLENGE_META_FILENAME
    st_link = os.lstat(meta_path)
    if stat.S_ISLNK(st_link.st_mode) or not stat.S_ISREG(st_link.st_mode):
        raise ValueError(f"Refusing symlink or non-regular metadata file: {label}")
    if st_link.st_nlink > 1:
        raise ValueError(f"Refusing hardlinked metadata file: {label}")
    return read_safe_json_file(meta_path, max_bytes=max_bytes)


def _scan_local_challenges(
    workspace_root: Path,
    limits: WorkspaceStatusLimits,
) -> Tuple[int, int, int, bool, Tuple[LocalCategoryCount, ...], List[str]]:
    """Bounded iterative DFS scan for `.challenge.json` files inside `workspace_root`."""
    try:
        st_root = os.lstat(workspace_root)
    except OSError as exc:
        return 0, 0, 1, False, (), [f"Cannot inspect workspace root: {redact_text(str(exc))}"]
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        return 0, 0, 1, False, (), ["Workspace root is not a real directory."]

    root_resolved = workspace_root.resolve()
    use_dir_fd = supports_dir_fd()
    root_fd: Optional[int] = None
    if use_dir_fd:
        o_dir = getattr(os, "O_DIRECTORY")
        o_nofollow = getattr(os, "O_NOFOLLOW")
        try:
            root_fd = os.open(root_resolved, os.O_RDONLY | o_dir | o_nofollow)
        except OSError as exc:
            return 0, 0, 1, False, (), [f"Cannot open workspace root safely: {redact_text(str(exc))}"]

    total = 0
    solved = 0
    meta_errors = 0
    truncated = False
    warnings: List[str] = []
    cat_totals: Dict[str, List[int]] = defaultdict(lambda: [0, 0])  # [total, solved]

    visited_entries = 0
    discovered_meta = 0
    budget_exhausted = False
    # Stack items: (directory_path, rel_parts, depth)
    stack: List[Tuple[Path, Tuple[str, ...], int]] = [(root_resolved, (), 0)]

    try:
        while stack:
            cur_dir, rel_parts, depth = stack.pop()
            if depth > limits.max_traversal_depth:
                truncated = True
                continue

            entries: List[os.DirEntry[str]] = []
            try:
                with os.scandir(cur_dir) as it:
                    for entry in it:
                        visited_entries += 1
                        if visited_entries > limits.max_visited_entries:
                            budget_exhausted = True
                            truncated = True
                            break
                        entries.append(entry)
            except OSError as exc:
                meta_errors += 1
                if len(warnings) < _MAX_METADATA_WARNINGS:
                    warnings.append(f"Unreadable directory {cur_dir.name}: {redact_text(str(exc))}")
                continue

            if budget_exhausted:
                break

            entries.sort(key=lambda e: e.name)
            subdirs: List[Tuple[Path, Tuple[str, ...], int]] = []
            for entry in entries:
                name = entry.name
                try:
                    if entry.is_symlink():
                        continue
                except OSError:
                    continue

                if depth > 0 and name == CHALLENGE_META_FILENAME:
                    discovered_meta += 1
                    if discovered_meta > limits.max_discovered_metadata_files:
                        budget_exhausted = True
                        truncated = True
                        break
                    rel_label = "/".join((*rel_parts, CHALLENGE_META_FILENAME))
                    fallback_cat = rel_parts[0] if len(rel_parts) >= 2 else "Uncategorized"
                    try:
                        if use_dir_fd and root_fd is not None:
                            raw_meta = _read_challenge_meta_posix(
                                root_fd, rel_parts, limits.max_meta_bytes, rel_label
                            )
                        else:
                            raw_meta = _read_challenge_meta_fallback(
                                root_resolved, cur_dir, limits.max_meta_bytes, rel_label
                            )
                        cat, is_solved, _, _ = _parse_local_challenge_meta(raw_meta, rel_label, fallback_cat)
                        total += 1
                        cat_totals[cat][0] += 1
                        if is_solved:
                            solved += 1
                            cat_totals[cat][1] += 1
                    except (json.JSONDecodeError, ValueError, OSError) as exc:
                        meta_errors += 1
                        if len(warnings) < _MAX_METADATA_WARNINGS:
                            warnings.append(f"Skipped invalid {rel_label}: {redact_text(str(exc))}")
                    continue

                if name in _SKIP_SCAN_DIRS or name.startswith("."):
                    continue

                try:
                    if entry.is_dir(follow_symlinks=False):
                        if depth + 1 > limits.max_traversal_depth:
                            truncated = True
                        else:
                            subdirs.append((cur_dir / name, (*rel_parts, name), depth + 1))
                except OSError:
                    continue

            if budget_exhausted:
                break
            for item in reversed(subdirs):
                stack.append(item)
    finally:
        if root_fd is not None:
            os.close(root_fd)

    if truncated:
        warnings.append("Local challenge scan reached traversal or entry limit; counts are partial.")

    categories = tuple(
        LocalCategoryCount(category=cat, total=cat_totals[cat][0], solved=cat_totals[cat][1])
        for cat in sorted(cat_totals)
    )
    return total, solved, meta_errors, truncated, categories, warnings


def _detect_current_challenge(
    workspace_root: Path,
    cwd: Path,
    max_meta_bytes: int,
) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    """Safely inspect `.challenge.json` if `cwd` is strictly inside `workspace_root`."""
    try:
        root_resolved = workspace_root.resolve()
        cwd_resolved = cwd.resolve()
        rel = cwd_resolved.relative_to(root_resolved)
    except ValueError:
        return None, None, None
    if not rel.parts:
        return None, None, None

    meta_path = cwd_resolved / CHALLENGE_META_FILENAME
    if not os.path.lexists(meta_path):
        return None, None, None
    try:
        st = os.lstat(meta_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            return None, None, None
        raw = read_safe_json_file(meta_path, max_bytes=max_meta_bytes)
        _, _, cid, name = _parse_local_challenge_meta(raw, CHALLENGE_META_FILENAME, rel.parts[0])
        return "/".join(rel.parts), cid, name
    except (json.JSONDecodeError, ValueError, OSError):
        return None, None, None


def collect_workspace_status(
    *,
    cwd: Optional[Path] = None,
    env_path: Optional[Path] = None,
    limits: Optional[WorkspaceStatusLimits] = None,
    cache_limits: Optional[CacheLimits] = None,
) -> WorkspaceStatusReport:
    """Collect a read-only summary of the local CTF workspace and offline cache."""
    import sqlite3

    from ctfshitcli.config_manager import _read_bounded_env_file, resolve_event_url
    from ctfshitcli.offline_cache import CACHE_SCHEMA_VERSION, OfflineCache, get_cache_path

    resolved_cwd = Path(cwd or Path.cwd()).resolve()
    active_limits = limits or WorkspaceStatusLimits()

    workspace_root, ws_error = probe_workspace_root(resolved_cwd)
    if ws_error is not None:
        return WorkspaceStatusReport(
            status="error",
            exit_code=1,
            workspace_found=False,
            workspace_root=None,
            cwd=resolved_cwd,
            config_source="invalid",
            errors=(redact_text(ws_error),),
        )
    if workspace_root is None:
        return WorkspaceStatusReport(
            status="error",
            exit_code=1,
            workspace_found=False,
            workspace_root=None,
            cwd=resolved_cwd,
            config_source="missing",
            errors=("No CTF workspace found. Run 'ctf init <url>' first.",),
        )

    warnings: List[str] = []
    errors: List[str] = []

    config_available = True
    config_valid: Optional[bool] = True
    config_source = "env" if env_path is not None else "workspace"
    event_name: Optional[str] = None
    event_origin: Optional[str] = None

    def _append_error(msg: str) -> None:
        safe = redact_text(msg)
        if safe not in errors:
            errors.append(safe)

    if env_path is not None:
        try:
            env_vals = _read_bounded_env_file(Path(env_path))
            cfg_errors, _, _, env_name = validate_env_config_values(env_vals)
            event_name = env_name
            if cfg_errors:
                config_valid = False
                config_source = "invalid"
                for err in cfg_errors:
                    _append_error(err)
        except FileNotFoundError as exc:
            config_available = False
            config_valid = False
            config_source = "invalid"
            _append_error(str(exc))
        except (ValueError, OSError) as exc:
            config_valid = False
            config_source = "invalid"
            _append_error(str(exc))
    else:
        ws_cfg_path = workspace_root / WORKSPACE_CONFIG_FILENAME
        try:
            raw_cfg = read_safe_json_file(ws_cfg_path, max_bytes=MAX_CONFIG_JSON_BYTES)
            if not isinstance(raw_cfg, dict):
                kind = "null" if raw_cfg is None else type(raw_cfg).__name__
                raise WorkspaceConfigError(f"Invalid {WORKSPACE_CONFIG_FILENAME}: expected JSON object, got {kind}.")
            cfg_errors, _, ws_origin, ws_name = validate_workspace_config_dict(raw_cfg)
            event_name = ws_name
            if cfg_errors:
                config_valid = False
                config_source = "invalid"
                for err in cfg_errors:
                    _append_error(err)
            elif ws_origin is None:
                # Valid workspace JSON without `ctf_url`: check fallback `.env` relative to `resolved_cwd`.
                cwd_env = resolved_cwd / ".env"
                if os.path.lexists(cwd_env):
                    try:
                        env_vals = _read_bounded_env_file(cwd_env)
                        env_errors, _, _, env_name = validate_env_config_values(env_vals)
                        if env_errors:
                            config_valid = False
                            config_source = "invalid"
                            for err in env_errors:
                                _append_error(err)
                        else:
                            if env_name is not None:
                                event_name = env_name
                            config_source = "env"
                    except (FileNotFoundError, ValueError, OSError) as exc:
                        config_valid = False
                        config_source = "invalid"
                        _append_error(str(exc))
        except (json.JSONDecodeError, ValueError, OSError) as exc:
            config_valid = False
            config_source = "invalid"
            _append_error(str(exc))

    # Reconcile event_origin strictly with resolve_event_url(env_path, workspace_root, cwd).
    if config_available and not (env_path is not None and config_valid is False):
        try:
            resolved_url = resolve_event_url(
                env_path=env_path,
                workspace_root=workspace_root,
                cwd=resolved_cwd,
            )
            if resolved_url is not None:
                origin_obj = parse_http_origin(resolved_url, allow_userinfo=True)
                event_origin = f"{origin_obj.scheme}://{origin_obj.host}:{origin_obj.port}"
                if env_path is None and config_source == "workspace" and os.getenv("CTF_URL") and not (
                    os.path.lexists(workspace_root / WORKSPACE_CONFIG_FILENAME)
                    and "ctf_url" in (read_safe_json_file(workspace_root / WORKSPACE_CONFIG_FILENAME, max_bytes=MAX_CONFIG_JSON_BYTES) or {})
                ):
                    config_source = "env"
            elif config_valid is not False:
                warnings.append("No CTFd event URL configured; cache event provenance cannot be verified.")
        except (FileNotFoundError, json.JSONDecodeError, ValueError, OSError) as exc:
            config_valid = False
            config_source = "invalid"
            _append_error(str(exc))

    local_total, local_solved, local_meta_errors, local_truncated, local_cats, scan_warnings = (
        _scan_local_challenges(workspace_root, active_limits)
    )
    warnings.extend(scan_warnings)
    cur_rel, cur_id, cur_name = _detect_current_challenge(
        workspace_root, resolved_cwd, active_limits.max_meta_bytes
    )

    # Read-only offline cache summary
    cache_status = "missing"
    cache_available = False
    cache_total: Optional[int] = None
    cache_solved: Optional[int] = None
    cache_earned_pts: Optional[int] = None
    cache_total_pts: Optional[int] = None
    cache_last_sync: Optional[str] = None
    cache_is_stale: Optional[bool] = None
    cache_is_legacy: Optional[bool] = None
    cache_origin: Optional[str] = None
    cache_event_name: Optional[str] = None
    cache_team_state: Optional[str] = None
    cache_cats: Tuple[CachedCategoryCount, ...] = ()

    db_path = get_cache_path(workspace_root)
    if not os.path.lexists(db_path):
        warnings.append("Offline cache 'ctf_cache.db' is not present; run 'ctf sync --offline' to populate.")
    else:
        in_query = False
        try:
            with OfflineCache(
                workspace_root,
                read_only=True,
                limits=cache_limits,
                expected_origin=event_origin,
            ) as cache:
                in_query = True
                summary_rows, meta = cache.get_status_summary()

            if not meta.is_legacy and meta.schema_version != CACHE_SCHEMA_VERSION:
                cache_status = "invalid_schema"
                errors.append(
                    f"Unsupported cache schema_version {meta.schema_version!r} "
                    f"(expected {CACHE_SCHEMA_VERSION!r})."
                )
            else:
                cache_available = True
                cache_status = "empty" if meta.row_count == 0 else "ok"
                cache_total = meta.row_count
                cache_solved = sum(int(r["solved"]) for r in summary_rows)
                cache_earned_pts = sum(int(r["earned_points"]) for r in summary_rows)
                cache_total_pts = sum(int(r["points"]) for r in summary_rows)
                cache_last_sync = meta.last_sync_at
                cache_is_stale = meta.is_stale
                cache_is_legacy = meta.is_legacy
                cache_origin = meta.event_origin
                cache_event_name = redact_text(meta.event_name) if meta.event_name else None
                cache_team_state = meta.team_state
                cache_cats = tuple(
                    CachedCategoryCount(
                        category=str(r["category"]),
                        total=int(r["total"]),
                        solved=int(r["solved"]),
                        points=int(r["points"]),
                    )
                    for r in summary_rows
                )

                if meta.row_count == 0:
                    warnings.append("Offline cache exists but contains 0 challenges.")
                if meta.is_stale:
                    warnings.append("Offline cache is stale; run 'ctf sync --offline' to refresh.")
                if meta.is_legacy:
                    warnings.append("Legacy offline cache detected without verified event provenance.")
                elif not meta.event_origin:
                    warnings.append("Offline cache has v1 metadata without a recorded event origin (unverified provenance).")
                if meta.team_state == "unavailable":
                    warnings.append("Cached team solves are unavailable (personal solves only).")
                elif meta.team_state == "retained_stale":
                    warnings.append("Cached team solves are retained from an older sync.")
        except CacheIdentityMismatchError as exc:
            cache_status = "identity_mismatch"
            errors.append(redact_text(str(exc)))
        except CacheResourceLimitError as exc:
            cache_status = "oversized"
            errors.append(redact_text(str(exc)))
        except CacheLockedError as exc:
            cache_status = "locked"
            errors.append(redact_text(str(exc)))
        except CacheCorruptError as exc:
            cache_status = "invalid_schema" if exc.reason == "invalid_schema" else "corrupt"
            errors.append(redact_text(str(exc)))
        except CacheValidationError as exc:
            if exc.reason in ("unsafe_path", "invalid_schema", "invalid_data"):
                cache_status = exc.reason
            elif in_query:
                cache_status = "invalid_data"
            else:
                cache_status = "unsafe_path"
            errors.append(redact_text(str(exc)))
        except (OfflineCacheError, sqlite3.DatabaseError) as exc:
            cache_status = "corrupt"
            errors.append(redact_text(str(exc)))
        except OSError as exc:
            cache_status = "unsafe_path"
            errors.append(redact_text(str(exc)))

    if errors:
        overall_status = "error"
        exit_code = 1
    elif local_truncated or local_meta_errors > 0:
        overall_status = "partial"
        exit_code = 0
    elif warnings:
        overall_status = "warning"
        exit_code = 0
    else:
        overall_status = "ok"
        exit_code = 0

    return WorkspaceStatusReport(
        status=overall_status,
        exit_code=exit_code,
        workspace_found=True,
        workspace_root=workspace_root,
        cwd=resolved_cwd,
        current_challenge_relpath=cur_rel,
        current_challenge_id=cur_id,
        current_challenge_name=redact_text(cur_name) if cur_name else None,
        config_available=config_available,
        config_valid=config_valid,
        config_source=config_source,
        event_name=event_name,
        event_origin=event_origin,
        local_challenges_available=True,
        local_challenges_total=local_total,
        local_challenges_solved=local_solved,
        local_challenges_unsolved=local_total - local_solved,
        local_metadata_errors=local_meta_errors,
        local_scan_truncated=local_truncated,
        local_categories=local_cats,
        cache_status=cache_status,
        cache_available=cache_available,
        cache_challenges_total=cache_total,
        cache_challenges_solved=cache_solved,
        cache_earned_points=cache_earned_pts,
        cache_total_points=cache_total_pts,
        cache_last_sync_at=cache_last_sync,
        cache_is_stale=cache_is_stale,
        cache_is_legacy=cache_is_legacy,
        cache_event_origin=cache_origin,
        cache_event_name=cache_event_name,
        cache_team_state=cache_team_state,
        cache_categories=cache_cats,
        warnings=tuple(warnings),
        errors=tuple(errors),
    )
