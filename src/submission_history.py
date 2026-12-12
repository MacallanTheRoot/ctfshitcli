"""
Submission History Module (v3.0)
Logs and retrieves local flag submission attempts.

Design rationale:
  - CTFd /api/v1/submissions requires admin token → unusable for normal users.
  - Instead, every 'ctf submit' and 'ctf watch' call writes to a local
    attempts.json file inside the challenge directory.
  - 'ctf submissions --id <id>' reads this file and renders a history table.
  - File location: <challenge_dir>/attempts.json
  - Format: a JSON array of attempt objects (appended on each submission).

Schema per attempt:
  {
    "challenge_id":   42,
    "challenge_name": "Easy SQLi",
    "flag":           "flag{...}",
    "result":         "correct" | "incorrect" | "already_solved" | "error",
    "message":        "CTFd response message",
    "source":         "submit" | "watch",
    "submitted_at":   "2025-05-08T14:00:00+03:00"
  }
"""

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from rich.table import Table

from src.security import (
    directory_write_lock,
    read_safe_json_at_fd,
    read_safe_json_file,
    redact_text,
    supports_dir_fd,
    write_regular_file_at_fd,
    write_text_file_atomic,
)
from src.ui_renderer import _safe_markup_text, console, render_info

logger = logging.getLogger(__name__)

ATTEMPTS_FILENAME = "attempts.json"
MAX_ATTEMPTS_JSON_BYTES = 10 * 1024 * 1024
MAX_META_JSON_BYTES = 1 * 1024 * 1024


# ── Write ─────────────────────────────────────────────────────────────────────

def log_attempt(
    challenge_dir: Path,
    challenge_id: int,
    challenge_name: str,
    flag: str,
    result: str,
    message: str,
    source: str = "submit",
) -> bool:
    """
    Append a submission attempt to <challenge_dir>/attempts.json.

    Creates the file if it doesn't exist. Refuses symlinks, special files,
    hardlink in-place writes, and malformed/non-list JSON without overwriting
    existing data.

    Returns:
        True if the attempt was atomically persisted, False otherwise.
    """
    chal_dir = Path(challenge_dir)
    if not chal_dir.is_dir():
        logger.error("Could not write %s: directory does not exist: %s", ATTEMPTS_FILENAME, chal_dir)
        return False

    entry: Dict[str, Any] = {
        "challenge_id":   challenge_id,
        "challenge_name": challenge_name,
        "flag":           flag,
        "result":         result,
        "message":        message,
        "source":         source,
        "submitted_at":   datetime.now(timezone.utc).astimezone().isoformat(),
    }

    attempts_path = chal_dir / ATTEMPTS_FILENAME

    try:
        if supports_dir_fd():
            o_dir = getattr(os, "O_DIRECTORY")
            o_nofollow = getattr(os, "O_NOFOLLOW")
            dir_fd = os.open(chal_dir.resolve(), os.O_RDONLY | o_dir | o_nofollow)
            try:
                with directory_write_lock(chal_dir, dir_fd=dir_fd):
                    try:
                        attempts = read_safe_json_at_fd(dir_fd, ATTEMPTS_FILENAME, max_bytes=MAX_ATTEMPTS_JSON_BYTES)
                    except FileNotFoundError:
                        attempts = []
                    if not isinstance(attempts, list):
                        logger.error("Refusing to overwrite non-list %s in %s", ATTEMPTS_FILENAME, chal_dir)
                        return False
                    attempts.append(entry)
                    payload = json.dumps(attempts, indent=2, ensure_ascii=False)
                    if len(payload.encode("utf-8")) > MAX_ATTEMPTS_JSON_BYTES:
                        logger.error(
                            "Refusing to overwrite %s: serialized size exceeds %d bytes",
                            ATTEMPTS_FILENAME,
                            MAX_ATTEMPTS_JSON_BYTES,
                        )
                        return False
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
            with directory_write_lock(chal_dir):
                try:
                    attempts = read_safe_json_file(attempts_path, max_bytes=MAX_ATTEMPTS_JSON_BYTES)
                except FileNotFoundError:
                    attempts = []
                if not isinstance(attempts, list):
                    logger.error("Refusing to overwrite non-list %s in %s", ATTEMPTS_FILENAME, chal_dir)
                    return False
                attempts.append(entry)
                payload = json.dumps(attempts, indent=2, ensure_ascii=False)
                if len(payload.encode("utf-8")) > MAX_ATTEMPTS_JSON_BYTES:
                    logger.error(
                        "Refusing to overwrite %s: serialized size exceeds %d bytes",
                        ATTEMPTS_FILENAME,
                        MAX_ATTEMPTS_JSON_BYTES,
                    )
                    return False
                write_text_file_atomic(
                    attempts_path,
                    payload,
                    mode=0o600,
                    preserve_existing_mode=False,
                )
        logger.debug("Logged attempt for #%s (%s) -> %s", challenge_id, result, attempts_path)
        return True
    except (json.JSONDecodeError, OSError, ValueError, TypeError) as exc:
        logger.error("Could not persist %s: %s", attempts_path, redact_text(str(exc)))
        return False


# ── Read ──────────────────────────────────────────────────────────────────────

def load_attempts(challenge_dir: Path) -> List[Dict[str, Any]]:
    """
    Load all submission attempts from <challenge_dir>/attempts.json.

    Args:
        challenge_dir: Challenge directory path.

    Returns:
        List of attempt dicts (oldest first). Empty list if no history.
    """
    attempts_path = Path(challenge_dir) / ATTEMPTS_FILENAME
    if not os.path.lexists(attempts_path):
        return []

    try:
        data = read_safe_json_file(attempts_path, max_bytes=MAX_ATTEMPTS_JSON_BYTES)
        if isinstance(data, list):
            return data
        logger.warning(f"Unexpected format in {attempts_path}")
        return []
    except (json.JSONDecodeError, OSError, ValueError) as e:
        logger.error("Could not read %s: %s", attempts_path, redact_text(str(e)))
        return []


def find_attempts_for_challenge(
    workspace_root: Path, challenge_id: int
) -> Optional[tuple[Path, List[Dict[str, Any]]]]:
    """
    Search the workspace tree for the attempts.json belonging to a challenge.

    Walks all subdirectories looking for .challenge.json files whose 'id'
    matches challenge_id, then reads the sibling attempts.json.

    Args:
        workspace_root: CTF workspace root path.
        challenge_id:   Challenge ID to look up.

    Returns:
        (challenge_dir, attempts_list) tuple, or None if not found.
    """
    workspace_root = Path(workspace_root)
    for meta_file in workspace_root.rglob(".challenge.json"):
        try:
            meta = read_safe_json_file(meta_file, max_bytes=MAX_META_JSON_BYTES)
            if not isinstance(meta, dict):
                continue
            raw_id = meta.get("id", -1)
            if isinstance(raw_id, bool):
                continue
            if int(raw_id) == challenge_id:
                challenge_dir = meta_file.parent
                attempts      = load_attempts(challenge_dir)
                return challenge_dir, attempts
        except (json.JSONDecodeError, OSError, ValueError, TypeError):
            continue
    return None


# ── Render ────────────────────────────────────────────────────────────────────

_RESULT_STYLE = {
    "correct":       "[bold green]✔ Correct[/bold green]",
    "already_solved":"[bold yellow]★ Already Solved[/bold yellow]",
    "incorrect":     "[bold red]✗ Incorrect[/bold red]",
    "error":         "[dim red]⚠ Error[/dim red]",
}

_SOURCE_STYLE = {
    "submit": "[cyan]manual[/cyan]",
    "watch":  "[magenta]auto[/magenta]",
}


def render_submission_history(
    attempts: List[Dict[str, Any]],
    challenge_id: int,
    challenge_name: str = "",
) -> None:
    """
    Render a challenge's submission history as a Rich table.

    Args:
        attempts:       List of attempt dicts from load_attempts().
        challenge_id:   Challenge ID (for table title).
        challenge_name: Optional human-readable name for the title.
    """
    if not attempts:
        render_info(
            "No Submission History",
            f"No local attempts found for challenge #{challenge_id}.\n"
            "Submissions are logged automatically when you run "
            "'ctf submit' or 'ctf watch'.",
        )
        return

    title_name = f" — {_safe_markup_text(challenge_name)}" if challenge_name else ""
    table = Table(
        title=f"[bold cyan]📋 Submission History  #{challenge_id}{title_name}[/bold cyan]",
        border_style="bright_black",
        header_style="bold cyan",
        show_lines=False,
        expand=False,
    )
    table.add_column("#",          style="dim",      width=4,  justify="right")
    table.add_column("Result",     width=18)
    table.add_column("Flag",       style="white",    width=35, no_wrap=True)
    table.add_column("Source",     width=10)
    table.add_column("Submitted",  style="dim",      width=22)
    table.add_column("Message",    style="dim white", width=30, no_wrap=False)

    for idx, attempt in enumerate(reversed(attempts), start=1):
        result     = attempt.get("result", "")
        flag_text  = attempt.get("flag", "")
        source     = attempt.get("source", "submit")
        submitted  = attempt.get("submitted_at", "")[:19].replace("T", " ")
        message    = attempt.get("message", "")

        # Truncate long flags for display
        flag_display = (
            flag_text[:32] + "…" if len(flag_text) > 32 else flag_text
        )

        table.add_row(
            str(idx),
            _RESULT_STYLE.get(result, f"[dim]{_safe_markup_text(result)}[/dim]"),
            _safe_markup_text(flag_display),
            _SOURCE_STYLE.get(source, _safe_markup_text(source)),
            _safe_markup_text(submitted),
            _safe_markup_text(message[:60]),
        )

    console.print(table)
    console.print(
        f"  [dim]Total attempts: {len(attempts)} · "
        f"Local log only (no admin API required)[/dim]\n"
    )
