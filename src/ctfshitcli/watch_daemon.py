"""
Watch Daemon Module (v3.0)
Monitors directory trees for 'flag.txt' changes and auto-submits found flags
using normalized submission outcomes, bounded resource controls, and safe
async task lifecycle management.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import json
import logging
import math
import os
import re
import stat
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Pattern, Set, Tuple

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from ctfshitcli.api_client import CTFdAPIClient
from ctfshitcli.config_manager import ConfigManager
from ctfshitcli.config_validators import validate_discord_include_flag_value
from ctfshitcli.discord_notifier import send_flag_notification
from ctfshitcli.security import (
    ensure_contained_path,
    parse_http_origin,
    read_safe_json_at_fd,
    read_safe_json_file,
    redact_text,
    supports_dir_fd,
)
from ctfshitcli.submission_history import log_attempt
from ctfshitcli.submission_outcomes import (
    NormalizedSubmissionOutcome,
    SubmissionOutcome,
    classify_submission_exception,
    normalize_submission_response,
)
from ctfshitcli.ui_renderer import _safe_markup_text, console
from ctfshitcli.workspace_manager import (
    CHALLENGE_META_FILENAME,
    MAX_CONFIG_JSON_BYTES,
    MAX_META_JSON_BYTES,
    WORKSPACE_CONFIG_FILENAME,
    portable_event_binding,
    update_challenge_meta,
)

logger = logging.getLogger(__name__)

# Default regex to match flags (e.g. flag{...} or CTF{...})
DEFAULT_PATTERN = r"(?:flag|CTF)\{.*?\}"

FileSignature = Tuple[int, int, int, int, int]
DedupKey = Tuple[str, int, str]


class WatcherSubmissionState(str, Enum):
    """Internal watcher submission lifecycle state."""

    OBSERVED = "observed"
    VALIDATED_PENDING = "validated_pending"
    IN_FLIGHT = "in_flight"
    CONFIRMED_CORRECT = "confirmed_correct"
    CONFIRMED_INCORRECT = "confirmed_incorrect"
    ALREADY_SOLVED = "already_solved"
    DEFINITE_TRANSIENT_REJECTION = "definite_transient_rejection"
    INDETERMINATE_REMOTE = "indeterminate_remote"
    LOCAL_PERSISTENCE_FAILURE = "local_persistence_failure"
    CANCELLED_BEFORE_SUBMISSION = "cancelled_before_submission"


@dataclass(frozen=True)
class WatcherLimits:
    """Finite resource boundaries enforced by the watch daemon."""

    max_flag_file_bytes: int = 64 * 1024
    max_flag_chars: int = 1_024
    max_matches_per_event: int = 16
    max_pending_events: int = 64
    max_pending_submissions: int = 64
    max_in_flight_submissions: int = 1
    max_dedup_entries: int = 2_048
    debounce_seconds: float = 0.05
    shutdown_timeout_seconds: float = 5.0
    default_ratelimit_cooldown_seconds: float = 5.0

    def __post_init__(self) -> None:
        for name in (
            "max_flag_file_bytes",
            "max_flag_chars",
            "max_matches_per_event",
            "max_pending_events",
            "max_pending_submissions",
            "max_in_flight_submissions",
            "max_dedup_entries",
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")

        for name, allow_zero in (
            ("debounce_seconds", True),
            ("shutdown_timeout_seconds", False),
            ("default_ratelimit_cooldown_seconds", True),
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"{name} must be a finite number, got {val!r}")
            num = float(val)
            if not math.isfinite(num) or (num < 0.0 if allow_zero else num <= 0.0):
                bound = ">= 0" if allow_zero else "> 0"
                raise ValueError(f"{name} must be finite and {bound}, got {val!r}")


@dataclass
class DedupEntry:
    """In-memory deduplication state for `(event_identity, challenge_id, flag_digest)`."""

    state: WatcherSubmissionState
    updated_at: float
    not_before: float = 0.0
    file_signature: Optional[FileSignature] = None
    remote_outcome: Optional[SubmissionOutcome] = None
    local_metadata_persisted: Optional[bool] = None
    local_history_persisted: Optional[bool] = None
    finalizing: bool = False
    deferred_flag_path: Optional[Path] = None
    deferred_observed_at: Optional[float] = None


@dataclass(frozen=True)
class _IngestedFlagSnapshot:
    """Off-loop bounded flag & metadata ingestion result."""

    flag_path: Path
    observed_at: float
    flags: Tuple[str, ...]
    truncated: bool
    file_signature: Optional[FileSignature]
    meta_missing: bool = False
    meta_error: Optional[str] = None
    challenge_id: Optional[int] = None
    challenge_name: str = ""
    category: str = ""
    points: Any = 0


@dataclass(frozen=True)
class _PendingSubmission:
    """Validated flag submission queued for async execution."""

    flag_path: Path
    challenge_id: int
    challenge_name: str
    category: str
    points: Any
    flag: str
    dedup_key: DedupKey
    file_signature: Optional[FileSignature]
    observed_at: float


def compute_event_identity(ctf_url: str) -> str:
    """Return canonical non-secret event origin `scheme://host:port`."""
    origin = parse_http_origin(ctf_url)
    return f"{origin.scheme}://{origin.host}:{origin.port}"


def validate_watch_workspace_config(
    config: ConfigManager,
    workspace_root: Optional[Path] = None,
) -> str:
    """
    Compute event identity and verify workspace `.ctf_config.json` does not
    conflict with the active `ConfigManager` event origin (preserving `--env`).
    """
    event_identity, _ = _read_watch_workspace_config(config, workspace_root)
    return event_identity


def _read_watch_workspace_config(
    config: ConfigManager, workspace_root: Optional[Path]
) -> Tuple[str, Dict[str, Any]]:
    active_identity = compute_event_identity(config.ctf_url)
    if workspace_root is None:
        return active_identity, {}

    cfg_path = Path(workspace_root) / WORKSPACE_CONFIG_FILENAME
    if not os.path.lexists(cfg_path):
        return active_identity, {}

    try:
        raw = read_safe_json_file(cfg_path, max_bytes=MAX_CONFIG_JSON_BYTES)
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        raise ValueError(
            f"Could not read workspace configuration {cfg_path}: {redact_text(str(exc))}"
        ) from exc

    if not isinstance(raw, dict):
        raise ValueError(f"Invalid {WORKSPACE_CONFIG_FILENAME}: expected JSON object.")

    ws_url = raw.get("ctf_url")
    if isinstance(ws_url, str) and ws_url.strip():
        ws_identity = compute_event_identity(ws_url.strip().rstrip("/"))
        if ws_identity != active_identity:
            raise ValueError(
                f"Active configuration event ({active_identity}) does not match "
                f"workspace {WORKSPACE_CONFIG_FILENAME} ({ws_identity}). "
                "Run inside the matching workspace or align --env."
            )
    return active_identity, raw


def _flag_digest(flag: str) -> str:
    """Return compact SHA-256 digest for in-memory deduplication keying."""
    return hashlib.sha256(flag.encode("utf-8")).hexdigest()


def _scan_builtin_prefix_flags(
    content: str,
    prefixes: Tuple[str, ...],
    *,
    max_flag_chars: int,
    max_matches: int,
    allow_empty_payload: bool = False,
    line_separators: str = "\r\n",
) -> Tuple[List[str], bool]:
    """
    Guaranteed O(n) single-pass scanner for `<prefix>{...}` flags across lines.

    Skips lines without `}` in O(len(line)) and advances monotonically so repeated
    incomplete prefixes (e.g. `flag{flag{flag{...`) never cause quadratic scanning.
    """
    open_re = re.compile(
        r"(?:" + "|".join(re.escape(p) for p in prefixes) + r")\{",
        re.IGNORECASE,
    )
    results: List[str] = []
    truncated = False

    if line_separators == "\n":
        segments = content.split("\n")
    else:
        segments = re.split(r"[\r\n]+", content)

    for line in segments:
        if "}" not in line:
            continue
        pos = 0
        next_close = line.find("}")
        while pos < len(line):
            match = open_re.search(line, pos)
            if match is None:
                break
            while next_close != -1 and next_close < match.end():
                next_close = line.find("}", next_close + 1)
            if next_close == -1:
                break
            if next_close == match.end() and not allow_empty_payload:
                pos = next_close + 1
                continue
            cand_len = next_close + 1 - match.start()
            if cand_len > max_flag_chars:
                logger.warning(
                    "WatchDaemon: Skipping matched flag exceeding max_flag_chars (%d)",
                    max_flag_chars,
                )
                pos = match.end()
                continue
            if len(results) >= max_matches:
                truncated = True
                return results, truncated
            results.append(line[match.start() : next_close + 1])
            pos = next_close + 1

    return results, truncated


def _extract_regex_matches(
    compiled: Pattern[str],
    content: str,
    *,
    max_flag_chars: int,
    max_matches: int,
) -> Tuple[List[str], bool]:
    """Extract bounded, non-empty matches from `content` using `match.group(0)`."""
    results: List[str] = []
    truncated = False
    for match in compiled.finditer(content):
        val = match.group(0)
        if not val or not val.strip():
            continue
        if len(val) > max_flag_chars:
            logger.warning(
                "WatchDaemon: Skipping matched flag exceeding max_flag_chars (%d)",
                max_flag_chars,
            )
            continue
        if len(results) >= max_matches:
            truncated = True
            break
        results.append(val)
    return results, truncated


def compile_flag_extractor(
    config: ConfigManager,
    pattern: str = DEFAULT_PATTERN,
    *,
    limits: Optional[WatcherLimits] = None,
) -> Tuple[str, Callable[[str], Tuple[List[str], bool]]]:
    """
    Validate and compile a bounded flag extractor from custom pattern or `config.flag_format`.

    Returns:
        `(display_pattern, extractor_fn)` where `extractor_fn(text)` returns
        `(matched_flags, truncated)`.
    """
    effective_limits = limits or WatcherLimits()
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("Watch pattern must be a non-empty string.")

    use_flag_format = (
        pattern == DEFAULT_PATTERN
        and isinstance(config.flag_format, str)
        and bool(config.flag_format.strip())
    )
    if use_flag_format:
        fmt = config.flag_format.strip()
        if "{}" not in fmt:
            raise ValueError(
                f"Invalid flag_format {fmt!r}: expected '{{}}' placeholder (e.g. 'CTF{{}}')."
            )
        prefix = fmt.split("{", 1)[0]
        if not prefix:
            raise ValueError(f"Invalid flag_format {fmt!r}: prefix before '{{' must not be empty.")
        display_pattern = re.escape(prefix) + r"\{.*?\}"

        def _extract_prefix(content: str) -> Tuple[List[str], bool]:
            return _scan_builtin_prefix_flags(
                content,
                (prefix,),
                max_flag_chars=effective_limits.max_flag_chars,
                max_matches=effective_limits.max_matches_per_event,
                allow_empty_payload=False,
                line_separators="\r\n",
            )

        return display_pattern, _extract_prefix

    if pattern == DEFAULT_PATTERN:
        def _extract_default(content: str) -> Tuple[List[str], bool]:
            return _scan_builtin_prefix_flags(
                content,
                ("flag", "CTF"),
                max_flag_chars=effective_limits.max_flag_chars,
                max_matches=effective_limits.max_matches_per_event,
                allow_empty_payload=True,
                line_separators="\r\n",
            )

        return DEFAULT_PATTERN, _extract_default

    try:
        compiled: Pattern[str] = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"Invalid watch regex pattern: {exc}") from exc

    def _extract_regex(content: str) -> Tuple[List[str], bool]:
        return _extract_regex_matches(
            compiled,
            content,
            max_flag_chars=effective_limits.max_flag_chars,
            max_matches=effective_limits.max_matches_per_event,
        )

    return pattern, _extract_regex


def _read_regular_text_from_fd(fd: int, label: object, max_bytes: int) -> Tuple[str, FileSignature]:
    """Read bounded UTF-8 text from an open regular file descriptor, always closing `fd`."""
    fd_open = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular flag file: {label}")
        if st.st_size > max_bytes:
            raise ValueError(
                f"Flag file exceeds byte limit ({st.st_size} > {max_bytes} bytes): {label}"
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
        raise ValueError(f"Flag file exceeds byte limit ({max_bytes} bytes): {label}")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Flag file is not valid UTF-8: {label}") from exc

    sig: FileSignature = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
    return text, sig


def _lexical_rel_parts(watch_root: Path, challenge_dir: Path) -> Tuple[Path, Tuple[str, ...]]:
    """Compute lexical relative path segments under `watch_root` without resolving symlinks inside it."""
    root_resolved = Path(watch_root).resolve()
    lexical_dir = Path(os.path.abspath(str(challenge_dir)))
    try:
        rel = lexical_dir.relative_to(root_resolved)
    except ValueError:
        contained = ensure_contained_path(root_resolved, challenge_dir, allow_equal=True)
        rel = contained.relative_to(root_resolved)
    return root_resolved, rel.parts


def _open_contained_dir_fd(watch_root: Path, challenge_dir: Path) -> Tuple[Path, int]:
    """
    Verify `challenge_dir` is inside `watch_root` without symlink traversal
    and return `(resolved_challenge_dir, open_dir_fd)`. Caller must close `dir_fd`.
    """
    root_resolved, rel_parts = _lexical_rel_parts(watch_root, challenge_dir)

    o_dir = getattr(os, "O_DIRECTORY")
    o_nofollow = getattr(os, "O_NOFOLLOW")
    cur_fd = os.open(root_resolved, os.O_RDONLY | o_dir | o_nofollow)
    cur_path = root_resolved
    try:
        for seg in rel_parts:
            cur_path = cur_path / seg
            try:
                next_fd = os.open(seg, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(f"Refusing symlink or non-directory component: {cur_path}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_path, cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _verify_contained_non_posix(watch_root: Path, flag_path: Path) -> Path:
    """Fallback containment & symlink check for platforms without dir_fd."""
    root_resolved, rel_parts = _lexical_rel_parts(watch_root, flag_path.parent)
    probe = root_resolved
    for seg in rel_parts:
        probe = probe / seg
        if probe.is_symlink():
            raise ValueError(f"Refusing symlink directory component: {probe}")
    if flag_path.is_symlink():
        raise ValueError(f"Refusing symlink flag file: {flag_path}")
    return ensure_contained_path(root_resolved, probe, allow_equal=True)


def _read_bounded_flag_file(
    flag_path: Path,
    *,
    watch_root: Optional[Path],
    max_bytes: int,
) -> Tuple[str, FileSignature]:
    """Safely read a regular `flag.txt` within `watch_root` without following symlinks or blocking on FIFOs."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    if watch_root is not None and supports_dir_fd():
        _, dir_fd = _open_contained_dir_fd(watch_root, flag_path.parent)
        try:
            try:
                fd = os.open(flag_path.name, os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"Refusing symlink flag file: {flag_path}") from exc
                if exc.errno in (errno.EISDIR, errno.ENXIO):
                    raise ValueError(f"Refusing non-regular flag file: {flag_path}") from exc
                raise
            return _read_regular_text_from_fd(fd, flag_path, max_bytes)
        finally:
            os.close(dir_fd)

    if watch_root is not None:
        _verify_contained_non_posix(watch_root, flag_path)

    if o_nofollow:
        try:
            fd = os.open(flag_path, os.O_RDONLY | o_nofollow | o_nonblock)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink flag file: {flag_path}") from exc
            if exc.errno in (errno.EISDIR, errno.ENXIO):
                raise ValueError(f"Refusing non-regular flag file: {flag_path}") from exc
            raise
        return _read_regular_text_from_fd(fd, flag_path, max_bytes)

    if not os.path.lexists(flag_path):
        raise FileNotFoundError(f"Flag file not found: {flag_path}")
    st_link = os.lstat(flag_path)
    if stat.S_ISLNK(st_link.st_mode):
        raise ValueError(f"Refusing symlink flag file: {flag_path}")
    if not stat.S_ISREG(st_link.st_mode):
        raise ValueError(f"Refusing non-regular flag file: {flag_path}")

    with open(flag_path, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular flag file: {flag_path}")
        if st.st_size > max_bytes:
            raise ValueError(f"Flag file exceeds byte limit ({st.st_size} > {max_bytes} bytes): {flag_path}")
        raw_bytes = handle.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Flag file exceeds byte limit ({max_bytes} bytes): {flag_path}")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Flag file is not valid UTF-8: {flag_path}") from exc
    sig: FileSignature = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
    return text, sig


def _read_challenge_metadata(
    challenge_dir: Path,
    *,
    watch_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Safely read `.challenge.json` from `challenge_dir`, validating containment when `watch_root` is set."""
    if watch_root is not None and supports_dir_fd():
        _, dir_fd = _open_contained_dir_fd(watch_root, challenge_dir)
        try:
            meta = read_safe_json_at_fd(dir_fd, CHALLENGE_META_FILENAME, max_bytes=MAX_META_JSON_BYTES)
        finally:
            os.close(dir_fd)
    else:
        if watch_root is not None:
            _verify_contained_non_posix(watch_root, challenge_dir / CHALLENGE_META_FILENAME)
        meta = read_safe_json_file(challenge_dir / CHALLENGE_META_FILENAME, max_bytes=MAX_META_JSON_BYTES)

    if not isinstance(meta, dict):
        raise ValueError(f"Invalid {CHALLENGE_META_FILENAME}: expected JSON object.")
    return meta


def _parse_valid_challenge_id(meta: Dict[str, Any]) -> Optional[int]:
    """Return positive non-boolean challenge ID or None."""
    cid = meta.get("id")
    if isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0:
        return None
    return cid


def _read_metadata_if_present(
    challenge_dir: Path,
    *,
    watch_root: Optional[Path] = None,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Read `.challenge.json` off the event loop if present, preserving containment checks."""
    meta_path = challenge_dir / CHALLENGE_META_FILENAME
    if not os.path.lexists(meta_path):
        return False, None
    return True, _read_challenge_metadata(challenge_dir, watch_root=watch_root)


def _read_flag_ingestion_snapshot(
    flag_path: Path,
    observed_at: float,
    *,
    watch_root: Optional[Path],
    max_bytes: int,
    extract_flags: Callable[[str], Tuple[List[str], bool]],
) -> Optional[_IngestedFlagSnapshot]:
    """Read `flag.txt` and `.challenge.json` off the event loop within finite byte limits."""
    challenge_dir = flag_path.parent
    content, file_sig = _read_bounded_flag_file(
        flag_path,
        watch_root=watch_root,
        max_bytes=max_bytes,
    )
    flags, truncated = extract_flags(content)
    if not flags:
        return _IngestedFlagSnapshot(
            flag_path=flag_path,
            observed_at=observed_at,
            flags=(),
            truncated=truncated,
            file_signature=file_sig,
        )

    try:
        present, meta = _read_metadata_if_present(challenge_dir, watch_root=watch_root)
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        return _IngestedFlagSnapshot(
            flag_path=flag_path,
            observed_at=observed_at,
            flags=tuple(flags),
            truncated=truncated,
            file_signature=file_sig,
            meta_error=redact_text(str(exc)),
        )

    if not present or meta is None:
        return _IngestedFlagSnapshot(
            flag_path=flag_path,
            observed_at=observed_at,
            flags=tuple(flags),
            truncated=truncated,
            file_signature=file_sig,
            meta_missing=True,
        )

    if portable_event_binding(meta)[0]:
        return _IngestedFlagSnapshot(
            flag_path=flag_path, observed_at=observed_at, flags=tuple(flags),
            truncated=truncated, file_signature=file_sig,
            meta_error="Restored challenge IDs require explicit selection. Skipping automatic submission.",
        )

    challenge_id = _parse_valid_challenge_id(meta)
    return _IngestedFlagSnapshot(
        flag_path=flag_path,
        observed_at=observed_at,
        flags=tuple(flags),
        truncated=truncated,
        file_signature=file_sig,
        challenge_id=challenge_id,
        challenge_name=str(meta.get("name") or challenge_dir.name),
        category=str(meta.get("category") or ""),
        points=meta.get("points", 0),
    )


class FlagFileHandler(FileSystemEventHandler):
    """
    Watchdog event handler for `flag.txt` creations, modifications, and moves.

    Bridges synchronous Watchdog callbacks to an asyncio worker without blocking
    the Watchdog thread, enforcing bounded queues, deduplication identity, and
    safe task lifecycle management.
    """

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        api_client: CTFdAPIClient,
        config: ConfigManager,
        pattern: str = DEFAULT_PATTERN,
        *,
        watch_root: Optional[Path] = None,
        limits: Optional[WatcherLimits] = None,
        event_identity: Optional[str] = None,
        workspace_discord_opt_out: bool = False,
        clock: Callable[[], float] = time.monotonic,
    ):
        super().__init__()
        self.loop = loop
        self.api_client = api_client
        self.config = config
        self.limits = limits or WatcherLimits()
        self.watch_root = Path(watch_root).resolve() if watch_root is not None else None
        self.event_identity = event_identity or compute_event_identity(config.ctf_url)
        self.workspace_discord_opt_out = workspace_discord_opt_out
        self._clock = clock

        self.display_pattern, self._extract_flags = compile_flag_extractor(
            config, pattern, limits=self.limits
        )

        self._state_lock = threading.Lock()
        self._pending_paths: "OrderedDict[str, float]" = OrderedDict()
        self._pending_submissions: Deque[_PendingSubmission] = deque()
        self._dedup: Dict[DedupKey, DedupEntry] = {}
        self._active_tasks: Set[asyncio.Task[Any]] = set()
        self._ingest_tasks: Set[asyncio.Task[Any]] = set()
        self._read_threads: Set[threading.Thread] = set()
        self._persist_threads: Set[threading.Thread] = set()
        self._worker_task: Optional[asyncio.Task[Any]] = None
        self._wakeup_event: Optional[asyncio.Event] = None
        self._idle_event: Optional[asyncio.Event] = None
        self._closing = False

    # ── Watchdog Thread Callbacks ─────────────────────────────────────────────

    def on_modified(self, event: FileSystemEvent) -> None:
        self._enqueue_fs_event(event)

    def on_created(self, event: FileSystemEvent) -> None:
        self._enqueue_fs_event(event)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._enqueue_fs_event(event, use_dest=True)

    def _enqueue_fs_event(self, event: FileSystemEvent, *, use_dest: bool = False) -> None:
        if event.is_directory:
            return
        raw_path = getattr(event, "dest_path", None) if use_dest else event.src_path
        if not raw_path:
            return
        path = Path(os.fsdecode(raw_path))
        if path.name.lower() != "flag.txt":
            return

        now = self._clock()
        path_key = str(path)
        with self._state_lock:
            if self._closing:
                return
            if path_key not in self._pending_paths and len(self._pending_paths) >= self.limits.max_pending_events:
                logger.warning(
                    "WatchDaemon: Pending event queue full (%d); dropping new event for %s",
                    self.limits.max_pending_events,
                    path.name,
                )
                return
            self._pending_paths[path_key] = now
            self._pending_paths.move_to_end(path_key)

        self._schedule_wakeup()

    def _schedule_wakeup(self) -> None:
        try:
            self.loop.call_soon_threadsafe(self._on_loop_wakeup)
        except RuntimeError:
            # Event loop already closed during shutdown.
            pass

    def _on_loop_wakeup(self) -> None:
        if self._closing:
            return
        if self._wakeup_event is None:
            self._wakeup_event = asyncio.Event()
        if self._idle_event is None:
            self._idle_event = asyncio.Event()
        self._idle_event.clear()
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = self.loop.create_task(self._run_worker())
            self._worker_task.add_done_callback(self._on_worker_done)
        self._wakeup_event.set()

    def _on_worker_done(self, task: asyncio.Task[Any]) -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.error("WatchDaemon: Worker task failed: %s", redact_text(str(exc)))

    # ── Worker & Scheduling ───────────────────────────────────────────────────

    def _max_read_workers(self) -> int:
        return max(2, self.limits.max_in_flight_submissions * 2)

    def _busy_read_slots_locked(self) -> int:
        stale = [t for t in self._read_threads if not t.is_alive()]
        for t in stale:
            self._read_threads.discard(t)
        return max(len(self._ingest_tasks), len(self._read_threads)) + len(self._active_tasks)

    async def _run_worker(self) -> None:
        assert self._wakeup_event is not None
        assert self._idle_event is not None

        while True:
            self._wakeup_event.clear()

            if self._closing:
                self._cancel_pending_submissions()
                break

            with self._state_lock:
                available_read_slots = max(
                    0,
                    self._max_read_workers() - self._busy_read_slots_locked(),
                )

            ready_paths, next_wait = self._pop_ready_paths(max_ready=available_read_slots)
            for flag_path, observed_at in ready_paths:
                if self._closing:
                    break
                task = self.loop.create_task(self._ingest_flag_file_async(flag_path, observed_at))
                with self._state_lock:
                    self._ingest_tasks.add(task)
                task.add_done_callback(self._on_ingest_task_done)

            self._dispatch_available_submissions()

            with self._state_lock:
                has_pending_paths = bool(self._pending_paths)
                has_pending_subs = bool(self._pending_submissions)
                has_active = bool(self._active_tasks)
                has_ingest = bool(self._ingest_tasks)
                can_admit_read = has_pending_paths and (
                    self._busy_read_slots_locked() < self._max_read_workers()
                )

            if not has_pending_paths and not has_pending_subs and not has_active and not has_ingest:
                self._idle_event.set()

            if self._closing:
                self._cancel_pending_submissions()
                break

            if next_wait is not None and next_wait > 0.0:
                try:
                    await asyncio.wait_for(self._wakeup_event.wait(), timeout=next_wait)
                except asyncio.TimeoutError:
                    pass
            elif (
                not can_admit_read
                and not (has_pending_subs and len(self._active_tasks) < self.limits.max_in_flight_submissions)
            ):
                await self._wakeup_event.wait()

    def _pop_ready_paths(self, *, max_ready: Optional[int] = None) -> Tuple[List[Tuple[Path, float]], Optional[float]]:
        now = self._clock()
        debounce = self.limits.debounce_seconds
        ready: List[Tuple[Path, float]] = []
        min_remaining: Optional[float] = None

        with self._state_lock:
            to_remove: List[str] = []
            for path_str, observed_at in self._pending_paths.items():
                elapsed = now - observed_at
                if elapsed >= debounce:
                    if max_ready is not None and len(ready) >= max_ready:
                        continue
                    ready.append((Path(path_str), observed_at))
                    to_remove.append(path_str)
                else:
                    rem = debounce - elapsed
                    if min_remaining is None or rem < min_remaining:
                        min_remaining = rem
            for key in to_remove:
                self._pending_paths.pop(key, None)

        return ready, min_remaining

    def _can_insert_dedup_locked(self, now: float) -> bool:
        if len(self._dedup) < self.limits.max_dedup_entries:
            return True
        expired_keys = [
            key
            for key, entry in self._dedup.items()
            if entry.state == WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION
            and not entry.finalizing
            and now >= entry.not_before
        ]
        for key in expired_keys:
            self._dedup.pop(key, None)
        return len(self._dedup) < self.limits.max_dedup_entries

    def _is_eligible_locked(
        self,
        dedup_key: DedupKey,
        *,
        observed_at: float,
        file_signature: Optional[FileSignature],
        now: float,
    ) -> bool:
        entry = self._dedup.get(dedup_key)
        if entry is None:
            return self._can_insert_dedup_locked(now)
        if entry.finalizing:
            return False

        if entry.state == WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION:
            if now < entry.not_before:
                return False
            if observed_at <= entry.updated_at:
                return False
            if file_signature is not None and entry.file_signature is not None and file_signature == entry.file_signature:
                return False
            return True

        return False

    async def _ingest_flag_file_async(self, flag_path: Path, observed_at: float) -> None:
        try:
            snapshot = await self._run_bounded_read(
                _read_flag_ingestion_snapshot,
                flag_path,
                observed_at,
                watch_root=self.watch_root,
                max_bytes=self.limits.max_flag_file_bytes,
                extract_flags=self._extract_flags,
                timeout=self.limits.shutdown_timeout_seconds,
            )
        except asyncio.CancelledError:
            raise
        except FileNotFoundError:
            return
        except (OSError, ValueError, TimeoutError) as exc:
            logger.warning("WatchDaemon: Skipping flag file %s: %s", flag_path.name, redact_text(str(exc)))
            return

        if snapshot is not None:
            self._commit_ingested_snapshot(snapshot)

    def _on_ingest_task_done(self, task: asyncio.Task[Any]) -> None:
        with self._state_lock:
            self._ingest_tasks.discard(task)
            no_more_work = (
                not self._pending_paths
                and not self._pending_submissions
                and not self._active_tasks
                and not self._ingest_tasks
            )
        if not task.cancelled():
            exc = task.exception()
            if exc is not None:
                logger.error("WatchDaemon: Ingestion task failed: %s", redact_text(str(exc)))
        if no_more_work and self._idle_event is not None:
            self._idle_event.set()
        if not self._closing and self._wakeup_event is not None:
            self._wakeup_event.set()

    def _ingest_flag_file(self, flag_path: Path, observed_at: float) -> None:
        try:
            snapshot = _read_flag_ingestion_snapshot(
                flag_path,
                observed_at,
                watch_root=self.watch_root,
                max_bytes=self.limits.max_flag_file_bytes,
                extract_flags=self._extract_flags,
            )
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            logger.warning("WatchDaemon: Skipping flag file %s: %s", flag_path.name, redact_text(str(exc)))
            return

        if snapshot is not None:
            self._commit_ingested_snapshot(snapshot)

    def _commit_ingested_snapshot(self, snapshot: _IngestedFlagSnapshot) -> None:
        flag_path = snapshot.flag_path
        challenge_dir = flag_path.parent

        if snapshot.truncated:
            logger.warning(
                "WatchDaemon: Truncated flag extraction in %s at max_matches_per_event=%d",
                _safe_markup_text(challenge_dir.name),
                self.limits.max_matches_per_event,
            )
        if not snapshot.flags:
            return

        if snapshot.meta_missing:
            console.print(
                f"[yellow]⚠ Auto-Submit:[/yellow] Captured flag in {_safe_markup_text(challenge_dir.name)}, "
                f"but no {CHALLENGE_META_FILENAME} found. Skipping."
            )
            return

        if snapshot.meta_error is not None:
            console.print(
                f"[red]✗ Auto-Submit:[/red] Failed to read metadata in {_safe_markup_text(challenge_dir.name)}: "
                f"{_safe_markup_text(snapshot.meta_error)}"
            )
            return

        challenge_id = snapshot.challenge_id
        if challenge_id is None:
            console.print(
                f"[red]✗ Auto-Submit:[/red] Invalid or missing 'id' in {_safe_markup_text(CHALLENGE_META_FILENAME)}"
            )
            return

        challenge_name = snapshot.challenge_name
        category = snapshot.category
        points = snapshot.points
        file_sig = snapshot.file_signature
        observed_at = snapshot.observed_at
        now = self._clock()

        for flag in snapshot.flags:
            dedup_key: DedupKey = (self.event_identity, challenge_id, _flag_digest(flag))
            with self._state_lock:
                if self._closing:
                    return
                existing_entry = self._dedup.get(dedup_key)
                if (
                    existing_entry is not None
                    and existing_entry.finalizing
                    and existing_entry.state == WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION
                    and now >= existing_entry.not_before
                    and observed_at > existing_entry.updated_at
                    and (
                        file_sig is None
                        or existing_entry.file_signature is None
                        or file_sig != existing_entry.file_signature
                    )
                ):
                    prev_obs = existing_entry.deferred_observed_at
                    if prev_obs is None or observed_at >= prev_obs:
                        existing_entry.deferred_flag_path = flag_path
                        existing_entry.deferred_observed_at = observed_at
                    continue

                if not self._is_eligible_locked(
                    dedup_key,
                    observed_at=observed_at,
                    file_signature=file_sig,
                    now=now,
                ):
                    if dedup_key not in self._dedup and len(self._dedup) >= self.limits.max_dedup_entries:
                        logger.warning(
                            "WatchDaemon: Deduplication capacity (%d) reached; failing closed.",
                            self.limits.max_dedup_entries,
                        )
                    continue
                if len(self._pending_submissions) >= self.limits.max_pending_submissions:
                    logger.warning(
                        "WatchDaemon: Pending submission queue full (%d); refusing additional submission.",
                        self.limits.max_pending_submissions,
                    )
                    break

                self._dedup[dedup_key] = DedupEntry(
                    state=WatcherSubmissionState.VALIDATED_PENDING,
                    updated_at=now,
                    file_signature=file_sig,
                )
                self._pending_submissions.append(
                    _PendingSubmission(
                        flag_path=flag_path,
                        challenge_id=challenge_id,
                        challenge_name=challenge_name,
                        category=category,
                        points=points,
                        flag=flag,
                        dedup_key=dedup_key,
                        file_signature=file_sig,
                        observed_at=observed_at,
                    )
                )

    def _dispatch_available_submissions(self) -> None:
        while True:
            item: Optional[_PendingSubmission] = None
            with self._state_lock:
                if self._closing:
                    break
                if len(self._active_tasks) >= self.limits.max_in_flight_submissions:
                    break
                if not self._pending_submissions:
                    break
                item = self._pending_submissions.popleft()

            if item is None:
                break

            task = self.loop.create_task(self._run_pending_submission(item))
            with self._state_lock:
                self._active_tasks.add(task)
            task.add_done_callback(self._on_submission_task_done)

    def _on_submission_task_done(self, task: asyncio.Task[Any]) -> None:
        with self._state_lock:
            self._active_tasks.discard(task)
            no_more_work = (
                not self._pending_paths
                and not self._pending_submissions
                and not self._active_tasks
                and not self._ingest_tasks
            )
        if not task.cancelled():
            exc = task.exception()
            if exc is not None:
                logger.error("WatchDaemon: Submission task failed: %s", redact_text(str(exc)))
        if no_more_work and self._idle_event is not None:
            self._idle_event.set()
        if not self._closing and self._wakeup_event is not None:
            self._wakeup_event.set()

    def _cancel_pending_submissions(self) -> None:
        with self._state_lock:
            while self._pending_submissions:
                item = self._pending_submissions.popleft()
                entry = self._dedup.get(item.dedup_key)
                if entry is not None and entry.state == WatcherSubmissionState.VALIDATED_PENDING:
                    self._dedup.pop(item.dedup_key, None)

    async def _run_pending_submission(self, item: _PendingSubmission) -> Optional[WatcherSubmissionState]:
        return await self._execute_submission(
            flag_path=item.flag_path,
            flag=item.flag,
            challenge_id=item.challenge_id,
            challenge_name=item.challenge_name,
            category=item.category,
            points=item.points,
            dedup_key=item.dedup_key,
            file_signature=item.file_signature,
            observed_at=item.observed_at,
        )

    # ── Submission & Outcome Handling ─────────────────────────────────────────

    async def _submit_async(
        self,
        flag_path: Path,
        flag: str,
        *,
        file_signature: Optional[FileSignature] = None,
        observed_at: Optional[float] = None,
    ) -> Optional[WatcherSubmissionState]:
        """Validate metadata and execute a single normalized flag submission."""
        challenge_dir = flag_path.parent
        try:
            present, meta = await self._run_bounded_read(
                _read_metadata_if_present,
                challenge_dir,
                watch_root=self.watch_root,
                timeout=self.limits.shutdown_timeout_seconds,
            )
        except (json.JSONDecodeError, OSError, ValueError, TimeoutError) as exc:
            console.print(
                f"[red]✗ Auto-Submit:[/red] Failed to read metadata in {_safe_markup_text(challenge_dir.name)}: "
                f"{_safe_markup_text(redact_text(str(exc)))}"
            )
            return None

        if not present or meta is None:
            console.print(
                f"[yellow]⚠ Auto-Submit:[/yellow] Captured flag in {_safe_markup_text(challenge_dir.name)}, "
                f"but no {CHALLENGE_META_FILENAME} found. Skipping."
            )
            return None

        if portable_event_binding(meta)[0]:
            console.print("[yellow]Restored challenge IDs require explicit selection. Skipping automatic submission.[/yellow]")
            return None

        challenge_id = _parse_valid_challenge_id(meta)
        if challenge_id is None:
            console.print(
                f"[red]✗ Auto-Submit:[/red] Invalid or missing 'id' in {_safe_markup_text(CHALLENGE_META_FILENAME)}"
            )
            return None

        challenge_name = str(meta.get("name") or challenge_dir.name)
        category = str(meta.get("category") or "")
        points = meta.get("points", 0)

        now = self._clock()
        obs_time = observed_at if observed_at is not None else now
        dedup_key: DedupKey = (self.event_identity, challenge_id, _flag_digest(flag))

        with self._state_lock:
            if self._closing:
                return WatcherSubmissionState.CANCELLED_BEFORE_SUBMISSION
            if not self._is_eligible_locked(
                dedup_key,
                observed_at=obs_time,
                file_signature=file_signature,
                now=now,
            ):
                return None
            self._dedup[dedup_key] = DedupEntry(
                state=WatcherSubmissionState.VALIDATED_PENDING,
                updated_at=now,
                file_signature=file_signature,
            )

        return await self._execute_submission(
            flag_path=flag_path,
            flag=flag,
            challenge_id=challenge_id,
            challenge_name=challenge_name,
            category=category,
            points=points,
            dedup_key=dedup_key,
            file_signature=file_signature,
            observed_at=obs_time,
        )

    async def _run_bounded_daemon(
        self,
        thread_pool: Set[threading.Thread],
        max_threads: int,
        thread_name: str,
        worker_label: str,
        fn: Callable[..., Any],
        *args: Any,
        timeout: float,
        **kwargs: Any,
    ) -> Any:
        """
        Execute blocking filesystem I/O in a bounded daemon thread so stalled
        operations cannot block the asyncio event loop or hold shutdown open.
        """
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()

        def _worker() -> None:
            current = threading.current_thread()
            try:
                res = fn(*args, **kwargs)
            except BaseException as exc:
                with self._state_lock:
                    thread_pool.discard(current)
                try:
                    loop.call_soon_threadsafe(lambda e=exc: fut.set_exception(e) if not fut.done() else None)
                except RuntimeError:
                    pass
            else:
                with self._state_lock:
                    thread_pool.discard(current)
                try:
                    loop.call_soon_threadsafe(lambda r=res: fut.set_result(r) if not fut.done() else None)
                except RuntimeError:
                    pass
            finally:
                with self._state_lock:
                    thread_pool.discard(current)
                    should_wake = (
                        thread_pool is self._read_threads
                        and not self._closing
                        and self._wakeup_event is not None
                    )
                if should_wake:
                    try:
                        loop.call_soon_threadsafe(self._wakeup_event.set)  # type: ignore[union-attr]
                    except RuntimeError:
                        pass

        thread = threading.Thread(target=_worker, name=thread_name, daemon=True)
        with self._state_lock:
            stale = [t for t in thread_pool if not t.is_alive()]
            for t in stale:
                thread_pool.discard(t)
            if len(thread_pool) >= max_threads:
                raise TimeoutError(f"{worker_label} worker capacity reached.")
            thread_pool.add(thread)

        try:
            thread.start()
        except Exception:
            with self._state_lock:
                thread_pool.discard(thread)
            raise

        try:
            return await asyncio.wait_for(fut, timeout=max(0.0, timeout))
        except asyncio.TimeoutError as exc:
            raise TimeoutError(f"{worker_label} timed out after {timeout:.2f}s") from exc

    async def _run_bounded_read(
        self,
        fn: Callable[..., Any],
        *args: Any,
        timeout: float,
        **kwargs: Any,
    ) -> Any:
        """Execute blocking watcher file/metadata reads in a bounded daemon thread."""
        return await self._run_bounded_daemon(
            self._read_threads,
            self._max_read_workers(),
            "ctf-watch-read",
            "Watcher read",
            fn,
            *args,
            timeout=timeout,
            **kwargs,
        )

    async def _run_bounded_persistence(
        self,
        fn: Callable[..., Any],
        *args: Any,
        timeout: float,
        **kwargs: Any,
    ) -> Any:
        """
        Execute blocking local persistence in a bounded daemon thread so stalled
        file I/O cannot hold the default executor / `asyncio.run` open past shutdown.
        """
        return await self._run_bounded_daemon(
            self._persist_threads,
            self._max_read_workers(),
            "ctf-watch-persist",
            "Local persistence",
            fn,
            *args,
            timeout=timeout,
            **kwargs,
        )

    async def _execute_submission(
        self,
        *,
        flag_path: Path,
        flag: str,
        challenge_id: int,
        challenge_name: str,
        category: str,
        points: Any,
        dedup_key: DedupKey,
        file_signature: Optional[FileSignature],
        observed_at: float,
    ) -> WatcherSubmissionState:
        challenge_dir = flag_path.parent
        sensitive = tuple(s for s in (flag, self.config.api_token) if isinstance(s, str) and s)

        with self._state_lock:
            if self._closing:
                entry = self._dedup.get(dedup_key)
                if entry is not None and entry.state == WatcherSubmissionState.VALIDATED_PENDING:
                    self._dedup.pop(dedup_key, None)
                return WatcherSubmissionState.CANCELLED_BEFORE_SUBMISSION

        # Revalidate local challenge identity BEFORE sending POST (off the event loop)
        try:
            pre_meta = await self._run_bounded_read(
                _read_challenge_metadata,
                challenge_dir,
                watch_root=self.watch_root,
                timeout=self.limits.shutdown_timeout_seconds,
            )
            event_binding = portable_event_binding(pre_meta)
            pre_id = None if event_binding[0] else _parse_valid_challenge_id(pre_meta)
        except asyncio.CancelledError:
            with self._state_lock:
                entry = self._dedup.get(dedup_key)
                if entry is not None and entry.state == WatcherSubmissionState.VALIDATED_PENDING:
                    self._dedup.pop(dedup_key, None)
            raise
        except (json.JSONDecodeError, OSError, ValueError, TimeoutError):
            pre_id = None
            event_binding = (False, None)
        if pre_id != challenge_id:
            with self._state_lock:
                entry = self._dedup.get(dedup_key)
                if entry is not None and entry.state == WatcherSubmissionState.VALIDATED_PENDING:
                    self._dedup.pop(dedup_key, None)
            console.print(
                "  [yellow]⚠ Challenge metadata identity changed before submission; skipping POST.[/yellow]"
            )
            return WatcherSubmissionState.CANCELLED_BEFORE_SUBMISSION

        with self._state_lock:
            if self._closing:
                entry = self._dedup.get(dedup_key)
                if entry is not None and entry.state == WatcherSubmissionState.VALIDATED_PENDING:
                    self._dedup.pop(dedup_key, None)
                return WatcherSubmissionState.CANCELLED_BEFORE_SUBMISSION
            self._dedup[dedup_key] = DedupEntry(
                state=WatcherSubmissionState.IN_FLIGHT,
                updated_at=self._clock(),
                file_signature=file_signature,
            )

        console.print(
            f"\n[bold magenta]🤖 Auto-Submit triggered![/bold magenta] Extracted flag for '{_safe_markup_text(challenge_name)}'"
        )

        normalized: NormalizedSubmissionOutcome
        try:
            response = await self.api_client.submit_flag(challenge_id, flag)
            normalized = normalize_submission_response(response, sensitive_values=sensitive)
        except asyncio.CancelledError:
            with self._state_lock:
                self._dedup[dedup_key] = DedupEntry(
                    state=WatcherSubmissionState.INDETERMINATE_REMOTE,
                    updated_at=self._clock(),
                    file_signature=file_signature,
                    remote_outcome=SubmissionOutcome.UNKNOWN,
                )
            raise
        except Exception as exc:
            normalized = classify_submission_exception(exc, sensitive_values=sensitive)

        now = self._clock()
        outcome = normalized.outcome

        # Record remote outcome in _dedup BEFORE off-loop persistence so timeout/cancellation never replays POST
        initial_state = self._classify_final_state(normalized, local_meta_ok=None, local_hist_ok=None)
        not_before = 0.0
        if initial_state == WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION:
            cooldown = normalized.retry_after
            if cooldown is None and outcome == SubmissionOutcome.RATELIMITED:
                cooldown = self.limits.default_ratelimit_cooldown_seconds
            if cooldown is not None:
                not_before = math.inf if math.isinf(cooldown) else (now + max(0.0, cooldown))

        with self._state_lock:
            self._dedup[dedup_key] = DedupEntry(
                state=initial_state,
                updated_at=max(now, observed_at),
                not_before=not_before,
                file_signature=file_signature,
                remote_outcome=outcome,
                local_metadata_persisted=None,
                local_history_persisted=None,
                finalizing=True,
            )

        local_meta_ok: Optional[bool] = None
        local_hist_ok: Optional[bool] = None
        persist_timeout = self.limits.shutdown_timeout_seconds
        finalized_normally = False

        try:
            if outcome == SubmissionOutcome.CORRECT:
                console.print(f"  [bold green]✔ Correct![/bold green] {_safe_markup_text(normalized.message)}")
                try:
                    local_meta_ok = await self._run_bounded_persistence(
                        update_challenge_meta,
                        challenge_dir,
                        expected_challenge_id=challenge_id,
                        expected_event_binding=event_binding,
                        lock_timeout=persist_timeout,
                        timeout=persist_timeout,
                        solved=True,
                        flag=flag,
                    )
                    if not local_meta_ok:
                        console.print("  [yellow]⚠ Could not update .challenge.json: file not found.[/yellow]")
                except (OSError, ValueError, TimeoutError) as exc:
                    local_meta_ok = False
                    logger.error("WatchDaemon: Failed to update .challenge.json: %s", redact_text(str(exc)))
                    console.print(
                        f"  [yellow]⚠ Could not update .challenge.json:[/yellow] {_safe_markup_text(redact_text(str(exc)))}"
                    )

            elif outcome == SubmissionOutcome.ALREADY_SOLVED:
                console.print(f"  [bold yellow]★ Already Solved![/bold yellow] {_safe_markup_text(normalized.message)}")
                try:
                    local_meta_ok = await self._run_bounded_persistence(
                        update_challenge_meta,
                        challenge_dir,
                        expected_challenge_id=challenge_id,
                        expected_event_binding=event_binding,
                        lock_timeout=persist_timeout,
                        timeout=persist_timeout,
                        solved=True,
                    )
                    if not local_meta_ok:
                        console.print("  [yellow]⚠ Could not update .challenge.json: file not found.[/yellow]")
                except (OSError, ValueError, TimeoutError) as exc:
                    local_meta_ok = False
                    logger.error("WatchDaemon: Failed to update .challenge.json: %s", redact_text(str(exc)))

            elif outcome == SubmissionOutcome.INCORRECT:
                console.print(f"  [bold red]✗ Incorrect.[/bold red] {_safe_markup_text(normalized.message)}")

            elif outcome in (SubmissionOutcome.PAUSED, SubmissionOutcome.RATELIMITED):
                label = "Competition Paused" if outcome == SubmissionOutcome.PAUSED else "Rate Limited"
                console.print(f"  [yellow]⏳ {label}:[/yellow] {_safe_markup_text(normalized.message)}")

            elif outcome == SubmissionOutcome.ERROR:
                console.print(f"  [red]✗ API Error:[/red] {_safe_markup_text(normalized.message)}")

            else:
                console.print(f"  [yellow]? Outcome Unknown:[/yellow] {_safe_markup_text(normalized.message)}")

            try:
                local_hist_ok = await self._run_bounded_persistence(
                    log_attempt,
                    challenge_dir=challenge_dir,
                    challenge_id=challenge_id,
                    challenge_name=challenge_name,
                    flag=flag,
                    result=outcome.value,
                    message=normalized.message or normalized.error or "",
                    source="watch",
                    expected_challenge_id=challenge_id,
                    expected_event_binding=event_binding,
                    lock_timeout=persist_timeout,
                    timeout=persist_timeout,
                )
            except Exception as exc:
                local_hist_ok = False
                logger.error("WatchDaemon: Failed to persist attempts.json: %s", redact_text(str(exc)))

            if not local_hist_ok:
                console.print("  [yellow]⚠ Could not persist local submission history (attempts.json).[/yellow]")

            final_state = self._classify_final_state(normalized, local_meta_ok=local_meta_ok, local_hist_ok=local_hist_ok)
            requeue_deferred: Optional[Tuple[Path, float]] = None
            with self._state_lock:
                prev_entry = self._dedup.get(dedup_key)
                if (
                    prev_entry is not None
                    and prev_entry.deferred_flag_path is not None
                    and prev_entry.deferred_observed_at is not None
                    and final_state == WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION
                    and not self._closing
                ):
                    requeue_deferred = (prev_entry.deferred_flag_path, prev_entry.deferred_observed_at)
                self._dedup[dedup_key] = DedupEntry(
                    state=final_state,
                    updated_at=max(now, observed_at),
                    not_before=not_before,
                    file_signature=file_signature,
                    remote_outcome=outcome,
                    local_metadata_persisted=local_meta_ok,
                    local_history_persisted=local_hist_ok,
                    finalizing=False,
                )
            finalized_normally = True
            if requeue_deferred is not None:
                self._requeue_deferred_observation(*requeue_deferred)
        finally:
            if not finalized_normally:
                cancelled_meta_ok = (
                    False
                    if (outcome in (SubmissionOutcome.CORRECT, SubmissionOutcome.ALREADY_SOLVED) and local_meta_ok is None)
                    else local_meta_ok
                )
                cancelled_hist_ok = False if local_hist_ok is None else local_hist_ok
                fallback_state = self._classify_final_state(
                    normalized,
                    local_meta_ok=cancelled_meta_ok,
                    local_hist_ok=cancelled_hist_ok,
                )
                requeue_deferred_fallback: Optional[Tuple[Path, float]] = None
                with self._state_lock:
                    prev_entry = self._dedup.get(dedup_key)
                    if (
                        prev_entry is not None
                        and prev_entry.deferred_flag_path is not None
                        and prev_entry.deferred_observed_at is not None
                        and fallback_state == WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION
                        and not self._closing
                    ):
                        requeue_deferred_fallback = (prev_entry.deferred_flag_path, prev_entry.deferred_observed_at)
                    self._dedup[dedup_key] = DedupEntry(
                        state=fallback_state,
                        updated_at=max(now, observed_at),
                        not_before=not_before,
                        file_signature=file_signature,
                        remote_outcome=outcome,
                        local_metadata_persisted=cancelled_meta_ok,
                        local_history_persisted=cancelled_hist_ok,
                        finalizing=False,
                    )
                if requeue_deferred_fallback is not None:
                    self._requeue_deferred_observation(*requeue_deferred_fallback)

        if outcome == SubmissionOutcome.CORRECT:
            webhook_url = self.config.discord_webhook_url
            if webhook_url:
                try:
                    await send_flag_notification(
                        webhook_url=webhook_url,
                        challenge_name=challenge_name,
                        challenge_id=challenge_id,
                        category=category,
                        points=points,
                        flag=flag,
                        source="watch",
                        include_flag=self.config.discord_include_flag and not self.workspace_discord_opt_out,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("WatchDaemon: Discord notification failed: %s", redact_text(str(exc)))

        return final_state

    @staticmethod
    def _classify_final_state(
        normalized: NormalizedSubmissionOutcome,
        *,
        local_meta_ok: Optional[bool],
        local_hist_ok: Optional[bool],
    ) -> WatcherSubmissionState:
        outcome = normalized.outcome
        if outcome == SubmissionOutcome.CORRECT:
            if local_meta_ok is False or local_hist_ok is False:
                return WatcherSubmissionState.LOCAL_PERSISTENCE_FAILURE
            return WatcherSubmissionState.CONFIRMED_CORRECT
        if outcome == SubmissionOutcome.ALREADY_SOLVED:
            if local_meta_ok is False or local_hist_ok is False:
                return WatcherSubmissionState.LOCAL_PERSISTENCE_FAILURE
            return WatcherSubmissionState.ALREADY_SOLVED
        if outcome == SubmissionOutcome.INCORRECT:
            return WatcherSubmissionState.CONFIRMED_INCORRECT
        if outcome in (SubmissionOutcome.PAUSED, SubmissionOutcome.RATELIMITED):
            return WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION
        if outcome == SubmissionOutcome.ERROR and normalized.definite_rejection and not normalized.indeterminate:
            return WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION
        return WatcherSubmissionState.INDETERMINATE_REMOTE

    # ── Lifecycle & Shutdown ──────────────────────────────────────────────────

    def get_dedup_state(self, challenge_id: int, flag: str) -> Optional[DedupEntry]:
        """Return a copy of the deduplication entry for inspection in tests."""
        key: DedupKey = (self.event_identity, challenge_id, _flag_digest(flag))
        with self._state_lock:
            entry = self._dedup.get(key)
            if entry is None:
                return None
            return DedupEntry(
                state=entry.state,
                updated_at=entry.updated_at,
                not_before=entry.not_before,
                file_signature=entry.file_signature,
                remote_outcome=entry.remote_outcome,
                local_metadata_persisted=entry.local_metadata_persisted,
                local_history_persisted=entry.local_history_persisted,
                finalizing=entry.finalizing,
            )

    def begin_shutdown(self) -> None:
        """Stop accepting new events and cancel unstarted pending submissions."""
        with self._state_lock:
            self._closing = True
            self._pending_paths.clear()
        self._cancel_pending_submissions()
        if self._wakeup_event is not None:
            try:
                self.loop.call_soon_threadsafe(self._wakeup_event.set)
            except RuntimeError:
                pass

    def _requeue_deferred_observation(self, flag_path: Path, observed_at: float) -> None:
        """Re-enqueue one coalesced observation that arrived during finalization."""
        path_key = str(flag_path)
        enqueued = False
        with self._state_lock:
            if self._closing:
                return
            if path_key in self._pending_paths:
                self._pending_paths[path_key] = max(self._pending_paths[path_key], observed_at)
                self._pending_paths.move_to_end(path_key)
                enqueued = True
            elif len(self._pending_paths) < self.limits.max_pending_events:
                self._pending_paths[path_key] = observed_at
                self._pending_paths.move_to_end(path_key)
                enqueued = True
        if enqueued:
            self._schedule_wakeup()

    async def wait_idle(self, timeout: float = 5.0) -> None:
        """Wait until all queued paths, ingestion tasks, pending submissions, and active tasks settle."""
        deadline = time.monotonic() + timeout
        while True:
            with self._state_lock:
                has_work = bool(
                    self._pending_paths
                    or self._ingest_tasks
                    or self._pending_submissions
                    or self._active_tasks
                )
            if not has_work and (self._idle_event is None or self._idle_event.is_set()):
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise asyncio.TimeoutError("Timed out waiting for watcher to become idle.")
            if self._idle_event is None or (has_work and self._idle_event.is_set()):
                await asyncio.sleep(0)
                continue
            await asyncio.wait_for(self._idle_event.wait(), timeout=remaining)

    async def shutdown(self, timeout: Optional[float] = None) -> None:
        """Drain or cancel tracked submission and worker tasks within `timeout`."""
        eff_timeout = self.limits.shutdown_timeout_seconds if timeout is None else timeout
        deadline = time.monotonic() + max(0.0, eff_timeout)
        self.begin_shutdown()

        with self._state_lock:
            active = list(self._active_tasks)

        if active:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*active, return_exceptions=True),
                    timeout=max(0.0, deadline - time.monotonic()),
                )
            except asyncio.TimeoutError:
                for task in active:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*active, return_exceptions=True)

        with self._state_lock:
            ingest = list(self._ingest_tasks)

        for task in ingest:
            if not task.done():
                task.cancel()
        if ingest:
            await asyncio.gather(*ingest, return_exceptions=True)

        if self._worker_task is not None and not self._worker_task.done():
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass

        while True:
            with self._state_lock:
                alive_persist = [t for t in self._persist_threads if t.is_alive()]
                self._persist_threads.intersection_update(alive_persist)
                alive_read = [t for t in self._read_threads if t.is_alive()]
                self._read_threads.intersection_update(alive_read)
            alive_count = len(alive_persist) + len(alive_read)
            if alive_count == 0:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                logger.warning(
                    "WatchDaemon: %d daemon worker(s) (%d read, %d persistence) still blocked in OS I/O after %.2fs shutdown budget.",
                    alive_count,
                    len(alive_read),
                    len(alive_persist),
                    eff_timeout,
                )
                break
            await asyncio.sleep(min(0.01, remaining))


async def start_watch_daemon(
    target_dir: Path,
    api_client: CTFdAPIClient,
    config: ConfigManager,
    pattern: str = DEFAULT_PATTERN,
    *,
    workspace_root: Optional[Path] = None,
    limits: Optional[WatcherLimits] = None,
    stop_event: Optional[asyncio.Event] = None,
) -> None:
    """
    Start the watchdog observer and block until stopped or cancelled.

    Args:
        target_dir:     Directory to watch (either workspace root or challenge dir).
        api_client:     Initialized API client.
        config:         Loaded config manager.
        pattern:        Regex pattern to extract flags.
        workspace_root: Optional workspace root for `.ctf_config.json` identity check.
        limits:         Optional finite resource limits.
        stop_event:     Optional asyncio.Event to stop the daemon cleanly.
    """
    resolved_target = Path(target_dir).resolve()
    if not resolved_target.is_dir():
        console.print(f"[red]Error:[/red] '{_safe_markup_text(resolved_target)}' is not a valid directory.")
        return

    event_identity, workspace_config = _read_watch_workspace_config(config, workspace_root)
    include_flag = workspace_config.get("discord_include_flag")
    workspace_discord_opt_out = include_flag is not None and not validate_discord_include_flag_value(include_flag)
    effective_limits = limits or WatcherLimits()

    loop = asyncio.get_running_loop()
    event_handler = FlagFileHandler(
        loop=loop,
        api_client=api_client,
        config=config,
        pattern=pattern,
        watch_root=resolved_target,
        limits=effective_limits,
        event_identity=event_identity,
        workspace_discord_opt_out=workspace_discord_opt_out,
    )

    observer = Observer()
    observer.schedule(event_handler, str(resolved_target), recursive=True)
    observer.start()

    console.print("[bold magenta]👁 Watch Daemon started[/bold magenta]")
    console.print(f"  Directory: [cyan]{_safe_markup_text(resolved_target)}[/cyan]")
    console.print(f"  Pattern:   [yellow]{_safe_markup_text(event_handler.display_pattern)}[/yellow]")
    console.print("  [dim]Monitoring for 'flag.txt' changes... Press Ctrl+C to stop.[/dim]\n")

    try:
        if stop_event is not None:
            await stop_event.wait()
        else:
            while True:
                await asyncio.sleep(1)
    finally:
        event_handler.begin_shutdown()
        observer.stop()
        try:
            await event_handler.shutdown(timeout=effective_limits.shutdown_timeout_seconds)
        finally:
            observer.join(timeout=effective_limits.shutdown_timeout_seconds)
            if observer.is_alive():
                logger.warning(
                    "WatchDaemon: Observer thread did not exit within %.1fs timeout.",
                    effective_limits.shutdown_timeout_seconds,
                )
        console.print("\n[dim]Watch Daemon stopped.[/dim]")
