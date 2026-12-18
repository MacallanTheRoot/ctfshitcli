"""
Submission History Module (v3.0)
Logs, retrieves, normalizes, and renders local flag submission attempts.

Design rationale:
  - CTFd /api/v1/submissions requires admin token → unusable for normal users.
  - Instead, every 'ctf submit' and 'ctf watch' call writes to a local
    attempts.json file inside the challenge directory.
  - 'ctf submissions --id <id>' reads this file and renders a history table.
  - File location: <challenge_dir>/attempts.json
  - Format: a JSON array of attempt objects (appended on each submission).

Canonical schema per attempt:
  {
    "challenge_id":   42,
    "challenge_name": "Easy SQLi",
    "flag":           "flag{...}",
    "result":         "correct" | "incorrect" | "already_solved" | "paused" | "ratelimited" | "error" | "unknown",
    "message":        "CTFd response message",
    "source":         "submit" | "watch",
    "submitted_at":   "2025-05-08T14:00:00+03:00"
  }
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from rich.table import Table

from ctfshitcli.models import HistoryLoadResult as HistoryLoadResult
from ctfshitcli.security import (
    directory_write_lock,
    encode_bounded_json,
    read_safe_json_at_fd,
    read_safe_json_file,
    redact_text,
    strip_control_chars,
    supports_dir_fd,
    write_regular_file_at_fd,
    write_text_file_atomic,
)
from ctfshitcli.submission_outcomes import SubmissionOutcome
from ctfshitcli.ui_renderer import _safe_markup_text, console, render_info
from ctfshitcli.workspace_manager import portable_event_binding

logger = logging.getLogger(__name__)

ATTEMPTS_FILENAME = "attempts.json"
MAX_ATTEMPTS_JSON_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_META_JSON_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_ATTEMPTS_RECORDS = 10_000
MAX_RENDERED_ATTEMPTS = 200
MAX_ATTEMPT_RECORD_BYTES = 16 * 1024  # 16 KiB
MAX_ATTEMPT_MESSAGE_CHARS = 1_024
MAX_ATTEMPT_FLAG_CHARS = 4_096
MAX_ATTEMPT_NAME_CHARS = 256
MAX_HISTORY_LOOKUP_DEPTH = 8
MAX_HISTORY_LOOKUP_ENTRIES = 5_000

_CANONICAL_RESULTS = frozenset(item.value for item in SubmissionOutcome)


# HistoryLoadResult is re-exported from ctfshitcli.models


def _normalize_logged_result(raw_result: Any) -> str:
    if not isinstance(raw_result, str):
        return SubmissionOutcome.UNKNOWN.value
    norm = raw_result.strip().lower()
    if norm == "rate_limited":
        return SubmissionOutcome.RATELIMITED.value
    if norm in _CANONICAL_RESULTS:
        return norm
    return SubmissionOutcome.UNKNOWN.value


# ── Write ─────────────────────────────────────────────────────────────────────

def log_attempt(
    challenge_dir: Path,
    challenge_id: int,
    challenge_name: str,
    flag: str,
    result: str,
    message: str,
    source: str = "submit",
    *,
    expected_challenge_id: Optional[int] = None,
    expected_event_binding: Optional[tuple[bool, object]] = None,
    lock_timeout: Optional[float] = None,
) -> bool:
    """
    Append a submission attempt to <challenge_dir>/attempts.json.

    Creates the file if it doesn't exist. Refuses symlinks, special files,
    hardlink in-place writes, oversized records, and malformed/non-list JSON
    without overwriting existing data.

    Returns:
        True if the attempt was atomically persisted, False otherwise.
    """
    chal_dir = Path(challenge_dir)
    if not chal_dir.is_dir():
        logger.error("Could not write %s: directory does not exist: %s", ATTEMPTS_FILENAME, chal_dir)
        return False

    flag_str = str(flag)
    if len(flag_str) > MAX_ATTEMPT_FLAG_CHARS:
        logger.error(
            "Refusing to persist %s: flag exceeds maximum length (%d chars)",
            ATTEMPTS_FILENAME,
            MAX_ATTEMPT_FLAG_CHARS,
        )
        return False

    norm_result = _normalize_logged_result(result)
    clean_name = str(challenge_name or "")[:MAX_ATTEMPT_NAME_CHARS]
    clean_message = redact_text(str(message or ""))[:MAX_ATTEMPT_MESSAGE_CHARS]
    clean_source = str(source or "submit").strip()[:32] or "submit"

    entry: Dict[str, Any] = {
        "challenge_id": challenge_id,
        "challenge_name": clean_name,
        "flag": flag_str,
        "result": norm_result,
        "message": clean_message,
        "source": clean_source,
        "submitted_at": datetime.now(timezone.utc).astimezone().isoformat(),
    }

    try:
        encode_bounded_json(
            entry,
            max_bytes=MAX_ATTEMPT_RECORD_BYTES,
            indent=None,
            ensure_ascii=False,
            label="attempt record",
        )
    except (ValueError, TypeError) as exc:
        logger.error("Refusing oversized or invalid attempt record: %s", redact_text(str(exc)))
        return False

    attempts_path = chal_dir / ATTEMPTS_FILENAME

    try:
        if supports_dir_fd():
            o_dir = getattr(os, "O_DIRECTORY")
            o_nofollow = getattr(os, "O_NOFOLLOW")
            dir_fd = os.open(chal_dir.resolve(), os.O_RDONLY | o_dir | o_nofollow)
            try:
                with directory_write_lock(chal_dir, dir_fd=dir_fd, timeout=lock_timeout):
                    if expected_challenge_id is not None or expected_event_binding is not None:
                        meta = read_safe_json_at_fd(dir_fd, ".challenge.json", max_bytes=MAX_META_JSON_BYTES)
                        actual_id = meta.get("id") if isinstance(meta, dict) else None
                        if expected_challenge_id is not None and (
                            not isinstance(meta, dict)
                            or not isinstance(actual_id, int)
                            or isinstance(actual_id, bool)
                            or actual_id <= 0
                            or actual_id != expected_challenge_id
                        ):
                            logger.warning(
                                "Skipping %s write in %s: challenge identity mismatch",
                                ATTEMPTS_FILENAME,
                                chal_dir,
                            )
                            return False
                        if expected_event_binding is not None and portable_event_binding(meta) != expected_event_binding:
                            logger.warning("Skipping %s write: challenge event binding changed", ATTEMPTS_FILENAME)
                            return False
                    try:
                        attempts = read_safe_json_at_fd(dir_fd, ATTEMPTS_FILENAME, max_bytes=MAX_ATTEMPTS_JSON_BYTES)
                    except FileNotFoundError:
                        attempts = []
                    if not isinstance(attempts, list):
                        logger.error("Refusing to overwrite non-list %s in %s", ATTEMPTS_FILENAME, chal_dir)
                        return False
                    if len(attempts) >= MAX_ATTEMPTS_RECORDS:
                        logger.error(
                            "Refusing to overwrite %s: record count limit (%d) reached",
                            ATTEMPTS_FILENAME,
                            MAX_ATTEMPTS_RECORDS,
                        )
                        return False
                    attempts.append(entry)
                    payload = encode_bounded_json(
                        attempts,
                        max_bytes=MAX_ATTEMPTS_JSON_BYTES,
                        indent=2,
                        ensure_ascii=False,
                        label=attempts_path,
                    )
                    write_regular_file_at_fd(
                        dir_fd,
                        ATTEMPTS_FILENAME,
                        payload,
                        exclusive=False,
                        mode=0o600,
                        preserve_existing_mode=False,
                    )
            finally:
                os.close(dir_fd)
        else:
            with directory_write_lock(chal_dir, timeout=lock_timeout):
                if expected_challenge_id is not None or expected_event_binding is not None:
                    meta = read_safe_json_file(chal_dir / ".challenge.json", max_bytes=MAX_META_JSON_BYTES)
                    actual_id = meta.get("id") if isinstance(meta, dict) else None
                    if expected_challenge_id is not None and (
                        not isinstance(meta, dict)
                        or not isinstance(actual_id, int)
                        or isinstance(actual_id, bool)
                        or actual_id <= 0
                        or actual_id != expected_challenge_id
                    ):
                        logger.warning(
                            "Skipping %s write in %s: challenge identity mismatch",
                            ATTEMPTS_FILENAME,
                            chal_dir,
                        )
                        return False
                    if expected_event_binding is not None and portable_event_binding(meta) != expected_event_binding:
                        logger.warning("Skipping %s write: challenge event binding changed", ATTEMPTS_FILENAME)
                        return False
                try:
                    attempts = read_safe_json_file(attempts_path, max_bytes=MAX_ATTEMPTS_JSON_BYTES)
                except FileNotFoundError:
                    attempts = []
                if not isinstance(attempts, list):
                    logger.error("Refusing to overwrite non-list %s in %s", ATTEMPTS_FILENAME, chal_dir)
                    return False
                if len(attempts) >= MAX_ATTEMPTS_RECORDS:
                    logger.error(
                        "Refusing to overwrite %s: record count limit (%d) reached",
                        ATTEMPTS_FILENAME,
                        MAX_ATTEMPTS_RECORDS,
                    )
                    return False
                attempts.append(entry)
                payload = encode_bounded_json(
                    attempts,
                    max_bytes=MAX_ATTEMPTS_JSON_BYTES,
                    indent=2,
                    ensure_ascii=False,
                    label=attempts_path,
                )
                write_text_file_atomic(
                    attempts_path,
                    payload,
                    mode=0o600,
                    preserve_existing_mode=False,
                )
        logger.debug("Logged attempt for #%s (%s) -> %s", challenge_id, norm_result, attempts_path)
        return True
    except (json.JSONDecodeError, OSError, ValueError, TypeError, TimeoutError) as exc:
        logger.error("Could not persist %s: %s", attempts_path, redact_text(str(exc)))
        return False


# ── Read ──────────────────────────────────────────────────────────────────────

def _safe_history_diagnostic(text: str) -> str:
    """Redact before and after removing controls that can separate credential fields."""
    return redact_text(strip_control_chars(redact_text(text)))


def load_attempts_result(challenge_dir: Path) -> HistoryLoadResult:
    """
    Load submission attempts from <challenge_dir>/attempts.json with explicit status.

    Distinguishes missing history from unreadable, corrupt, or oversized history.
    """
    attempts_path = Path(challenge_dir) / ATTEMPTS_FILENAME
    if not os.path.lexists(attempts_path):
        return HistoryLoadResult(attempts=[], status="missing", error=None, path=attempts_path)

    try:
        data = read_safe_json_file(attempts_path, max_bytes=MAX_ATTEMPTS_JSON_BYTES)
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        detail = _safe_history_diagnostic(str(exc))
        err_msg = f"Could not read {attempts_path.name}: {detail}"
        logger.error("Could not read %s: %s", _safe_history_diagnostic(str(attempts_path)), detail)
        return HistoryLoadResult(attempts=[], status="error", error=err_msg, path=attempts_path)

    if not isinstance(data, list):
        err_msg = f"Invalid format in {attempts_path.name}: expected JSON array."
        logger.warning("Unexpected format in %s", _safe_history_diagnostic(str(attempts_path)))
        return HistoryLoadResult(attempts=[], status="error", error=err_msg, path=attempts_path)

    if len(data) > MAX_ATTEMPTS_RECORDS:
        err_msg = f"{attempts_path.name} exceeds maximum record limit ({len(data)} > {MAX_ATTEMPTS_RECORDS})."
        logger.error("%s", err_msg)
        return HistoryLoadResult(attempts=[], status="error", error=err_msg, path=attempts_path)

    return HistoryLoadResult(attempts=data, status="ok", error=None, path=attempts_path)


def load_attempts(challenge_dir: Path) -> List[Dict[str, Any]]:
    """
    Load all submission attempts from <challenge_dir>/attempts.json.

    Returns:
        List of attempt dicts (oldest first). Empty list if absent or unreadable.
    """
    res = load_attempts_result(challenge_dir)
    return res.attempts if res.status == "ok" else []


def _iter_bounded_challenge_meta_files(workspace_root: Path) -> Tuple[List[Path], Optional[str]]:
    """Bounded incremental scandir walk for .challenge.json files, skipping symlinks and hidden dirs."""
    found: List[Path] = []
    if not workspace_root.is_dir():
        return found, None

    stack: List[Tuple[Path, int]] = [(workspace_root, 0)]
    visited_entries = 0
    truncation_reason: Optional[str] = None

    while stack:
        current_dir, depth = stack.pop()
        if depth > MAX_HISTORY_LOOKUP_DEPTH:
            truncation_reason = truncation_reason or "depth"
            continue
        try:
            with os.scandir(current_dir) as it:
                for entry in it:
                    visited_entries += 1
                    if visited_entries > MAX_HISTORY_LOOKUP_ENTRIES:
                        logger.warning(
                            "Stopped workspace history lookup after visiting %d entries",
                            MAX_HISTORY_LOOKUP_ENTRIES,
                        )
                        return found, "entry"

                    try:
                        if entry.is_symlink():
                            continue
                        if entry.name == ".challenge.json" and entry.is_file(follow_symlinks=False):
                            found.append(Path(entry.path))
                        elif entry.is_dir(follow_symlinks=False):
                            if entry.name.startswith("."):
                                continue
                            if depth + 1 <= MAX_HISTORY_LOOKUP_DEPTH:
                                stack.append((Path(entry.path), depth + 1))
                            else:
                                truncation_reason = truncation_reason or "depth"
                    except OSError:
                        continue
        except OSError:
            continue

    return found, truncation_reason


def find_attempts_result_for_challenge(
    workspace_root: Path, challenge_id: int
) -> Optional[Tuple[Path, HistoryLoadResult]]:
    """
    Search the workspace tree (bounded) for a challenge's attempts.json and load status.
    """
    root = Path(workspace_root)
    meta_files, truncation_reason = _iter_bounded_challenge_meta_files(root)
    for meta_file in meta_files:
        try:
            meta = read_safe_json_file(meta_file, max_bytes=MAX_META_JSON_BYTES)
            if not isinstance(meta, dict):
                continue
            raw_id = meta.get("id", -1)
            if isinstance(raw_id, bool):
                continue
            if int(raw_id) == challenge_id:
                challenge_dir = meta_file.parent
                load_res = load_attempts_result(challenge_dir)
                return challenge_dir, load_res
        except (json.JSONDecodeError, OSError, ValueError, TypeError):
            continue
    if truncation_reason == "entry":
        return root, HistoryLoadResult(
            attempts=[],
            status="error",
            error=(
                f"Workspace history search exceeded entry limit ({MAX_HISTORY_LOOKUP_ENTRIES} entries) "
                f"before finding challenge #{challenge_id}. Run 'ctf submissions' inside the challenge directory."
            ),
            path=root / ATTEMPTS_FILENAME,
        )
    if truncation_reason == "depth":
        return root, HistoryLoadResult(
            attempts=[],
            status="error",
            error=(
                f"Workspace history search exceeded depth limit ({MAX_HISTORY_LOOKUP_DEPTH} levels) "
                f"before finding challenge #{challenge_id}. Run 'ctf submissions' inside the challenge directory."
            ),
            path=root / ATTEMPTS_FILENAME,
        )
    return None


def find_attempts_for_challenge(
    workspace_root: Path, challenge_id: int
) -> Optional[Tuple[Path, List[Dict[str, Any]]]]:
    """
    Search the workspace tree for the attempts.json belonging to a challenge.

    Returns:
        (challenge_dir, attempts_list) tuple, or None if not found.
    """
    res = find_attempts_result_for_challenge(workspace_root, challenge_id)
    if res is None:
        return None
    challenge_dir, load_res = res
    return challenge_dir, (load_res.attempts if load_res.status == "ok" else [])


# ── Normalization & Render ────────────────────────────────────────────────────

def _normalize_status_token(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    norm = raw.strip().lower()
    if not norm:
        return None
    if norm == "rate_limited":
        return SubmissionOutcome.RATELIMITED.value
    if norm in _CANONICAL_RESULTS:
        return norm
    return SubmissionOutcome.UNKNOWN.value


def _format_history_timestamp(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return "—"
    cleaned = raw.strip()
    iso_candidate = f"{cleaned[:-1]}+00:00" if cleaned.endswith("Z") else cleaned
    try:
        dt = datetime.fromisoformat(iso_candidate)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        pass
    if len(cleaned) >= 19 and cleaned[4:5] == "-" and cleaned[7:8] == "-":
        return cleaned[:19].replace("T", " ")
    return cleaned[:22]


def history_record_outcome(entry: Dict[str, Any]) -> str:
    """Resolve canonical and legacy outcome fields without reading flag text."""
    canon_res = _normalize_status_token(entry.get("result"))
    legacy_status = _normalize_status_token(entry.get("status"))
    legacy_correct = entry.get("correct") if isinstance(entry.get("correct"), bool) else None

    if canon_res is not None:
        resolved = canon_res
    elif legacy_status is not None:
        resolved = legacy_status
    elif legacy_correct is True:
        resolved = SubmissionOutcome.CORRECT.value
    elif legacy_correct is False:
        resolved = SubmissionOutcome.INCORRECT.value
    else:
        resolved = SubmissionOutcome.UNKNOWN.value

    claims_correct = (
        canon_res == SubmissionOutcome.CORRECT.value
        or legacy_status == SubmissionOutcome.CORRECT.value
        or legacy_correct is True
    )
    claims_non_correct = (
        (canon_res is not None and canon_res != SubmissionOutcome.CORRECT.value)
        or (legacy_status is not None and legacy_status != SubmissionOutcome.CORRECT.value)
        or legacy_correct is False
    )
    if claims_correct and claims_non_correct:
        return SubmissionOutcome.UNKNOWN.value
    return resolved


def normalize_history_record(entry: Any) -> Dict[str, Any]:
    """
    Normalize a canonical or legacy attempt record for rendering.

    Precedence:
      - Outcome: canonical `result` > legacy `status` > legacy `correct` (bool).
        Conflicting correctness claims vs non-correct fields resolve conservatively to `unknown`.
      - Timestamp: `submitted_at` > `timestamp` > `time`.
    """
    if not isinstance(entry, dict):
        return {
            "result": SubmissionOutcome.ERROR.value,
            "flag": "—",
            "source": "unknown",
            "submitted_at": "—",
            "message": "Malformed history entry (expected object)",
            "malformed": True,
        }

    resolved = history_record_outcome(entry)

    raw_ts = entry.get("submitted_at")
    if not (isinstance(raw_ts, str) and raw_ts.strip()):
        raw_ts = entry.get("timestamp")
    if not (isinstance(raw_ts, str) and raw_ts.strip()):
        raw_ts = entry.get("time")

    raw_flag = entry.get("flag")
    flag_str = raw_flag if isinstance(raw_flag, str) else ("" if raw_flag is None else str(raw_flag))

    raw_source = entry.get("source")
    source_str = raw_source.strip() if isinstance(raw_source, str) and raw_source.strip() else "submit"

    raw_msg = entry.get("message")
    msg_str = raw_msg if isinstance(raw_msg, str) else ("" if raw_msg is None else str(raw_msg))

    return {
        "result": resolved,
        "flag": flag_str,
        "source": source_str,
        "submitted_at": _format_history_timestamp(raw_ts),
        "message": msg_str,
        "malformed": False,
    }


_RESULT_STYLE = {
    "correct": "[bold green]✔ Correct[/bold green]",
    "already_solved": "[bold yellow]★ Already Solved[/bold yellow]",
    "incorrect": "[bold red]✗ Incorrect[/bold red]",
    "paused": "[yellow]⏸ Paused[/yellow]",
    "ratelimited": "[yellow]⏳ Rate Limited[/yellow]",
    "error": "[dim red]⚠ Error[/dim red]",
    "unknown": "[yellow]? Unknown[/yellow]",
}

_SOURCE_STYLE = {
    "submit": "[cyan]manual[/cyan]",
    "watch": "[magenta]auto[/magenta]",
}


def render_submission_history(
    attempts: List[Dict[str, Any]],
    challenge_id: Optional[int] = None,
    challenge_name: str = "",
) -> None:
    """
    Authoritative Rich table renderer for local submission history.

    Supports canonical and legacy schemas, all normalized outcomes, and bounded row rendering.
    """
    if not attempts:
        detail = (
            f"No local attempts found for challenge #{challenge_id}.\n"
            if challenge_id is not None
            else "No local attempts found.\n"
        )
        render_info(
            "No Submission History",
            detail
            + "Submissions are logged automatically when you run 'ctf submit' or 'ctf watch'.",
        )
        return

    id_label = f"  #{challenge_id}" if challenge_id is not None else ""
    title_name = f" — {_safe_markup_text(challenge_name)}" if challenge_name else ""
    table = Table(
        title=f"[bold cyan]📋 Submission History{id_label}{title_name}[/bold cyan]",
        border_style="bright_black",
        header_style="bold cyan",
        show_lines=False,
        expand=False,
    )
    table.add_column("#", style="dim", width=4, justify="right")
    table.add_column("Result", width=18)
    table.add_column("Flag", style="white", width=35, no_wrap=True)
    table.add_column("Source", width=10)
    table.add_column("Submitted", style="dim", width=22)
    table.add_column("Message", style="dim white", width=30, no_wrap=False)

    newest_first = list(reversed(attempts))
    truncated = len(newest_first) > MAX_RENDERED_ATTEMPTS
    visible = newest_first[:MAX_RENDERED_ATTEMPTS]

    for idx, raw_attempt in enumerate(visible, start=1):
        norm = normalize_history_record(raw_attempt)
        result = norm["result"]
        flag_text = norm["flag"]
        source = norm["source"]
        submitted = norm["submitted_at"]
        message = norm["message"]

        flag_display = flag_text[:32] + "…" if len(flag_text) > 32 else flag_text

        table.add_row(
            str(idx),
            _RESULT_STYLE.get(result, f"[dim]{_safe_markup_text(result)}[/dim]"),
            _safe_markup_text(flag_display),
            _SOURCE_STYLE.get(source, _safe_markup_text(source)),
            _safe_markup_text(submitted),
            _safe_markup_text(message[:120]),
        )

    console.print(table)
    trunc_note = (
        f" (showing newest {MAX_RENDERED_ATTEMPTS} of {len(attempts)})"
        if truncated
        else ""
    )
    console.print(
        f"  [dim]Total attempts: {len(attempts)}{trunc_note} · "
        f"Local log only (no admin API required)[/dim]\n"
    )
