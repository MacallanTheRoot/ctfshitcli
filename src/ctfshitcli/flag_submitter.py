"""
Flag Submitter Module
Handles single and bulk flag submissions with rate-limit safeguards (jitter),
normalized outcome classification, and bounded CSV resource controls.
"""

from __future__ import annotations

import asyncio
import csv
from dataclasses import dataclass
import errno
import io
import logging
import math
import os
from pathlib import Path
import random
import stat
import time
from typing import Any, Dict, List, Optional, Tuple

from ctfshitcli.api_client import APIError, CTFdAPIClient
from ctfshitcli.security import redact_text
from ctfshitcli.submission_outcomes import (
    NormalizedSubmissionOutcome,
    SubmissionOutcome,
    classify_submission_exception,
    normalize_submission_response,
)
from ctfshitcli.ui_renderer import (
    _safe_markup_text,
    clear_line,
    console,
    print_loading,
    render_bulk_submission_summary,
    render_error,
    render_flag_result,
)

logger = logging.getLogger(__name__)


class _BulkDeadlineExpiredBeforePost(Exception):
    """Internal signal that bulk duration budget expired before issuing POST."""


@dataclass(frozen=True)
class BulkSubmissionLimits:
    """Finite resource boundaries enforced for bulk CSV flag submissions."""

    max_csv_bytes: int = 1 * 1024 * 1024  # 1 MiB
    max_visited_rows: int = 2_000
    max_records: int = 500
    max_field_chars: int = 4_096
    max_flag_chars: int = 1_024
    max_duration_seconds: float = 1_800.0
    allow_symlinks: bool = False

    def __post_init__(self) -> None:
        for name in (
            "max_csv_bytes",
            "max_visited_rows",
            "max_records",
            "max_field_chars",
            "max_flag_chars",
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")
        if isinstance(self.max_duration_seconds, bool) or not isinstance(
            self.max_duration_seconds, (int, float)
        ):
            raise ValueError(
                f"max_duration_seconds must be a positive number, got {self.max_duration_seconds!r}"
            )
        dur = float(self.max_duration_seconds)
        if not math.isfinite(dur) or dur <= 0.0:
            raise ValueError(
                f"max_duration_seconds must be finite and positive, got {self.max_duration_seconds!r}"
            )


class FlagSubmissionResult:
    """Represents the normalized result of a flag submission."""

    def __init__(
        self,
        challenge_id: int,
        challenge_name: str,
        flag: str,
        success: bool,
        correct: Optional[bool] = None,
        message: str = "",
        error: Optional[str] = None,
        status: str = "",
        *,
        outcome: Optional[SubmissionOutcome] = None,
        raw_status: Optional[str] = None,
        remote_response_received: bool = False,
        definite_rejection: bool = False,
        indeterminate: bool = False,
        local_history_persisted: Optional[bool] = None,
        local_metadata_persisted: Optional[bool] = None,
        local_persistence_errors: Optional[List[str]] = None,
    ):
        """
        Initialize submission result.

        Args:
            challenge_id:             Challenge ID.
            challenge_name:           Challenge name.
            flag:                     Flag that was submitted.
            success:                  Whether the HTTP request succeeded.
            correct:                  Whether the flag was confirmed correct (None if unknown).
            message:                  Human-readable message from CTFd.
            error:                    Error string if submission raised or was invalid.
            status:                   Canonical or raw status string.
            outcome:                  Normalized SubmissionOutcome enum value.
            raw_status:               Raw status string from server if any.
            remote_response_received: Whether a valid HTTP/API response was received.
            definite_rejection:       Whether the attempt was definitely rejected.
            indeterminate:            Whether remote state is unknown/ambiguous.
        """
        if outcome is None:
            norm = (status or "").strip().lower()
            if norm == "correct" and correct is True:
                resolved_outcome = SubmissionOutcome.CORRECT
            elif norm == "already_solved":
                resolved_outcome = SubmissionOutcome.ALREADY_SOLVED
            elif norm == "incorrect":
                resolved_outcome = SubmissionOutcome.INCORRECT
            elif norm == "paused":
                resolved_outcome = SubmissionOutcome.PAUSED
            elif norm in ("ratelimited", "rate_limited"):
                resolved_outcome = SubmissionOutcome.RATELIMITED
            elif norm == "unknown":
                resolved_outcome = SubmissionOutcome.UNKNOWN
            elif error or norm == "error":
                resolved_outcome = SubmissionOutcome.ERROR
            elif correct is True and success:
                resolved_outcome = SubmissionOutcome.CORRECT
            elif correct is False and success:
                resolved_outcome = SubmissionOutcome.INCORRECT
            else:
                resolved_outcome = SubmissionOutcome.UNKNOWN
        else:
            resolved_outcome = outcome

        if correct is None and resolved_outcome != SubmissionOutcome.UNKNOWN:
            resolved_correct: Optional[bool] = resolved_outcome == SubmissionOutcome.CORRECT
        else:
            resolved_correct = correct

        self.challenge_id = challenge_id
        self.challenge_name = challenge_name
        self.flag = flag
        self.success = success
        self.correct = resolved_correct
        self.message = message
        self.error = error
        self.outcome = resolved_outcome
        self.raw_status = raw_status if raw_status is not None else (status or None)
        self.status = resolved_outcome.value
        self.remote_response_received = remote_response_received
        self.definite_rejection = definite_rejection
        self.indeterminate = indeterminate
        self.local_history_persisted = local_history_persisted
        self.local_metadata_persisted = local_metadata_persisted
        self.local_persistence_errors = list(local_persistence_errors or [])

    @property
    def accepted(self) -> bool:
        return self.outcome == SubmissionOutcome.CORRECT

    @property
    def already_solved(self) -> bool:
        return self.outcome == SubmissionOutcome.ALREADY_SOLVED

    @property
    def terminal(self) -> bool:
        return self.outcome in (SubmissionOutcome.CORRECT, SubmissionOutcome.ALREADY_SOLVED)

    @classmethod
    def from_normalized(
        cls,
        *,
        challenge_id: int,
        challenge_name: str,
        flag: str,
        normalized: NormalizedSubmissionOutcome,
    ) -> "FlagSubmissionResult":
        correct_flag: Optional[bool]
        if normalized.outcome == SubmissionOutcome.CORRECT:
            correct_flag = True
        elif normalized.outcome == SubmissionOutcome.UNKNOWN:
            correct_flag = None
        else:
            correct_flag = False

        return cls(
            challenge_id=challenge_id,
            challenge_name=challenge_name,
            flag=flag,
            success=normalized.remote_response_received and not normalized.indeterminate and normalized.outcome != SubmissionOutcome.ERROR,
            correct=correct_flag,
            message=normalized.message,
            error=normalized.error,
            status=normalized.outcome.value,
            outcome=normalized.outcome,
            raw_status=normalized.raw_status,
            remote_response_received=normalized.remote_response_received,
            definite_rejection=normalized.definite_rejection,
            indeterminate=normalized.indeterminate,
        )

    def __repr__(self) -> str:
        return f"<FlagResult #{self.challenge_id}: {self.outcome.value}>"


def _read_bounded_csv_text(csv_file_path: Path, limits: BulkSubmissionLimits) -> str:
    if not os.path.lexists(csv_file_path):
        raise FileNotFoundError(f"CSV file not found: {csv_file_path}")

    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0) if not limits.allow_symlinks else 0
    if not limits.allow_symlinks and o_nofollow == 0 and os.path.islink(csv_file_path):
        raise ValueError(f"Refusing symlink CSV file: {csv_file_path}")
    flags = os.O_RDONLY | o_nonblock | o_nofollow

    try:
        fd = os.open(csv_file_path, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink CSV file: {csv_file_path}") from exc
        if exc.errno in (errno.EISDIR, errno.ENXIO):
            raise ValueError(f"Refusing non-regular CSV file: {csv_file_path}") from exc
        raise ValueError(f"Could not open CSV file safely: {exc}") from exc

    fd_open = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular CSV file: {csv_file_path}")
        if st.st_size > limits.max_csv_bytes:
            raise ValueError(
                f"CSV file exceeds size limit ({st.st_size} > {limits.max_csv_bytes} bytes)."
            )
        with os.fdopen(fd, "rb") as handle:
            fd_open = False
            raw_bytes = handle.read(limits.max_csv_bytes + 1)
    finally:
        if fd_open:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw_bytes) > limits.max_csv_bytes:
        raise ValueError(f"CSV file exceeds size limit ({limits.max_csv_bytes} bytes).")

    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("CSV file is not valid UTF-8.") from exc


def _load_bulk_csv_records(
    csv_file_path: Path,
    limits: BulkSubmissionLimits,
) -> Tuple[List[Tuple[int, str]], int]:
    """
    Safely read and validate a bulk submission CSV before any network call.

    Returns:
        (accepted_records, invalid_row_count)
    """
    text = _read_bounded_csv_text(csv_file_path, limits)
    reader = csv.reader(io.StringIO(text, newline=""))

    flaglist: List[Tuple[int, str]] = []
    invalid_rows = 0
    visited_rows = 0

    try:
        for row_num, row in enumerate(reader, start=1):
            visited_rows += 1
            if visited_rows > limits.max_visited_rows:
                raise ValueError(
                    f"CSV exceeds maximum visited row limit ({limits.max_visited_rows})."
                )

            for cell in row:
                if len(cell) > limits.max_field_chars:
                    raise ValueError(
                        f"CSV row {row_num} contains a field exceeding {limits.max_field_chars} characters."
                    )

            if not row or all(not cell.strip() for cell in row):
                continue

            first_col = row[0].strip()
            if row_num == 1 and first_col.lower() in ("challenge_id", "id", "challenge"):
                continue

            try:
                challenge_id = int(first_col)
                if challenge_id <= 0:
                    raise ValueError("challenge_id must be positive")
            except ValueError:
                invalid_rows += 1
                logger.warning("CSV row %d: invalid challenge_id, skipping", row_num)
                continue

            flag = row[1].strip() if len(row) > 1 else ""
            if not flag:
                invalid_rows += 1
                logger.warning("CSV row %d: empty flag, skipping", row_num)
                continue

            if len(flag) > limits.max_flag_chars:
                raise ValueError(
                    f"CSV row {row_num}: flag exceeds maximum length ({limits.max_flag_chars} chars)."
                )

            if len(flaglist) >= limits.max_records:
                raise ValueError(
                    f"CSV exceeds maximum accepted record limit ({limits.max_records})."
                )
            flaglist.append((challenge_id, flag))
    except csv.Error as exc:
        raise ValueError(f"Invalid CSV format: {exc}") from exc

    if not flaglist:
        raise ValueError("No valid flags found in CSV file")

    return flaglist, invalid_rows


class FlagSubmitter:
    """
    Handles single and bulk flag submissions to CTFd.
    Implements jitter-based rate limiting to avoid bans.
    """

    # Jitter parameters (seconds)
    MIN_JITTER = 0.5
    MAX_JITTER = 3.0

    def __init__(self, api_client: CTFdAPIClient):
        """
        Initialize FlagSubmitter.

        Args:
            api_client: Initialized CTFdAPIClient instance.
        """
        self.api_client = api_client
        self._active_bulk_deadline: Optional[float] = None

    async def submit_single_flag(
        self, challenge_id: int, flag: str
    ) -> FlagSubmissionResult:
        """
        Submit a single flag for a challenge.

        Args:
            challenge_id: Target challenge ID.
            flag: Flag string to submit.

        Returns:
            FlagSubmissionResult with normalized submission details.
        """
        if isinstance(challenge_id, bool) or not isinstance(challenge_id, int) or challenge_id <= 0:
            return FlagSubmissionResult(
                challenge_id=challenge_id if isinstance(challenge_id, int) and not isinstance(challenge_id, bool) else 0,
                challenge_name=f"Challenge #{challenge_id}",
                flag=str(flag),
                success=False,
                correct=False,
                message="Invalid challenge ID: must be a positive integer.",
                error="Invalid challenge ID: must be a positive integer.",
                outcome=SubmissionOutcome.ERROR,
                raw_status="error",
                remote_response_received=False,
                definite_rejection=True,
                indeterminate=False,
            )

        if not isinstance(flag, str) or not flag.strip():
            return FlagSubmissionResult(
                challenge_id=challenge_id,
                challenge_name=f"Challenge #{challenge_id}",
                flag="",
                success=False,
                correct=False,
                message="Flag must not be empty.",
                error="Flag must not be empty.",
                outcome=SubmissionOutcome.ERROR,
                raw_status="error",
                remote_response_received=False,
                definite_rejection=True,
                indeterminate=False,
            )

        logger.info("Submitting flag for challenge %s", challenge_id)
        challenge_name = f"Challenge #{challenge_id}"

        try:
            # Fetch challenge name (best-effort — don't fail submission if it errors)
            bulk_deadline = self._active_bulk_deadline
            try:
                lookup_timeout = (bulk_deadline - time.monotonic()) if bulk_deadline is not None else None
                if lookup_timeout is None or lookup_timeout > 0.0:
                    try:
                        challenge_info = await self.api_client.get_challenge(
                            challenge_id, operation_timeout=lookup_timeout
                        )
                    except TypeError:
                        challenge_info = await self.api_client.get_challenge(challenge_id)
                    raw_name = challenge_info.get("name")
                    if isinstance(raw_name, str) and raw_name.strip():
                        challenge_name = raw_name.strip()
            except APIError:
                pass

            post_timeout: Optional[float] = None
            if bulk_deadline is not None:
                post_timeout = bulk_deadline - time.monotonic()
                if post_timeout <= 0.0:
                    raise _BulkDeadlineExpiredBeforePost()

            sensitive = [
                s for s in (flag, getattr(self.api_client, "api_token", "")) if isinstance(s, str) and s
            ]
            try:
                response = await self.api_client.submit_flag(
                    challenge_id, flag, operation_timeout=post_timeout
                )
            except TypeError:
                response = await self.api_client.submit_flag(challenge_id, flag)
            normalized = normalize_submission_response(response, sensitive_values=sensitive)
            logger.info(
                "Flag submission for #%s: outcome=%s raw_status=%r",
                challenge_id,
                normalized.outcome.value,
                normalized.raw_status,
            )
            return FlagSubmissionResult.from_normalized(
                challenge_id=challenge_id,
                challenge_name=challenge_name,
                flag=flag,
                normalized=normalized,
            )

        except APIError as e:
            logger.error(
                "Error submitting flag for challenge %s: %s",
                challenge_id,
                redact_text(str(e)),
            )
            normalized = classify_submission_exception(
                e,
                sensitive_values=[
                    s for s in (flag, getattr(self.api_client, "api_token", "")) if isinstance(s, str) and s
                ],
            )
            return FlagSubmissionResult.from_normalized(
                challenge_id=challenge_id,
                challenge_name=challenge_name,
                flag=flag,
                normalized=normalized,
            )

    async def submit_bulk_flags(
        self,
        csv_file_path: Path,
        jitter: bool = True,
        *,
        limits: Optional[BulkSubmissionLimits] = None,
    ) -> Tuple[List[FlagSubmissionResult], Dict[str, int]]:
        """
        Submit multiple flags from a CSV file sequentially within resource bounds.
        CSV format: challenge_id, flag (with optional header row)

        Args:
            csv_file_path: Path to CSV file.
            jitter:        Whether to add random delays between submissions.
            limits:        Optional BulkSubmissionLimits override.

        Returns:
            Tuple of (list of results, summary dict with exact invariants).

        Raises:
            FileNotFoundError: If CSV file doesn't exist.
            ValueError:        If CSV format, object type, or resource bounds are invalid.
        """
        active_limits = limits or BulkSubmissionLimits()
        csv_path = Path(csv_file_path)

        logger.info("Reading flags from CSV: %s", csv_path)
        flaglist, invalid_rows = _load_bulk_csv_records(csv_path, active_limits)
        logger.info(
            "Parsed %d valid flag record(s) from CSV (%d invalid/empty row(s) skipped)",
            len(flaglist),
            invalid_rows,
        )

        results: List[FlagSubmissionResult] = []
        summary: Dict[str, int] = {
            "total": len(flaglist),
            "submitted": 0,
            "correct": 0,
            "incorrect": 0,
            "already_solved": 0,
            "paused": 0,
            "ratelimited": 0,
            "errors": 0,
            "ambiguous": 0,
            "unprocessed": 0,
            "invalid_rows": invalid_rows,
            # Convenience aliases for the canonical `correct`, `incorrect`, and `unprocessed`
            # buckets (distinct from pre-3.0 conflated counts where errors/already_solved
            # were folded into `failed`/`skipped`).
            "successful": 0,
            "failed": 0,
            "skipped": 0,
        }

        deadline = time.monotonic() + active_limits.max_duration_seconds
        print_loading(f"Submitting {len(flaglist)} flags...")

        try:
            for idx, (challenge_id, flag) in enumerate(flaglist, start=1):
                if time.monotonic() >= deadline:
                    logger.warning(
                        "Bulk submission duration limit (%.1fs) reached; stopping with %d unprocessed record(s)",
                        active_limits.max_duration_seconds,
                        len(flaglist) - len(results),
                    )
                    break

                if idx > 1 and jitter:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        break
                    delay = min(random.uniform(self.MIN_JITTER, self.MAX_JITTER), remaining)
                    logger.debug("Jitter delay: %.2fs before submission %d", delay, idx)
                    await asyncio.sleep(delay)
                    if time.monotonic() >= deadline:
                        break

                prev_deadline = self._active_bulk_deadline
                self._active_bulk_deadline = deadline
                try:
                    result = await self.submit_single_flag(challenge_id, flag)
                except _BulkDeadlineExpiredBeforePost:
                    logger.warning(
                        "Bulk submission duration limit (%.1fs) reached before POST; leaving %d record(s) unprocessed",
                        active_limits.max_duration_seconds,
                        len(flaglist) - len(results),
                    )
                    break
                finally:
                    self._active_bulk_deadline = prev_deadline
                results.append(result)
                summary["submitted"] += 1

                if result.outcome == SubmissionOutcome.CORRECT:
                    summary["correct"] += 1
                    summary["successful"] += 1
                elif result.outcome == SubmissionOutcome.INCORRECT:
                    summary["incorrect"] += 1
                    summary["failed"] += 1
                elif result.outcome == SubmissionOutcome.ALREADY_SOLVED:
                    summary["already_solved"] += 1
                elif result.outcome == SubmissionOutcome.PAUSED:
                    summary["paused"] += 1
                elif result.outcome == SubmissionOutcome.RATELIMITED:
                    summary["ratelimited"] += 1
                elif result.outcome == SubmissionOutcome.ERROR:
                    summary["errors"] += 1
                else:
                    summary["ambiguous"] += 1

                print_loading(
                    f"Submitting flags... ({idx}/{len(flaglist)}) "
                    f"[✓{summary['correct']} ✗{summary['incorrect']} "
                    f"★{summary['already_solved']} ⚠{summary['errors'] + summary['ambiguous']}]"
                )
        finally:
            clear_line()

        summary["unprocessed"] = summary["total"] - summary["submitted"]
        summary["skipped"] = summary["unprocessed"]

        logger.info(
            "Bulk submission completed: total=%d submitted=%d correct=%d incorrect=%d "
            "already_solved=%d paused=%d ratelimited=%d errors=%d ambiguous=%d unprocessed=%d",
            summary["total"],
            summary["submitted"],
            summary["correct"],
            summary["incorrect"],
            summary["already_solved"],
            summary["paused"],
            summary["ratelimited"],
            summary["errors"],
            summary["ambiguous"],
            summary["unprocessed"],
        )

        return results, summary

    def display_single_result(self, result: FlagSubmissionResult) -> None:
        """
        Display result of a single flag submission.

        Args:
            result: FlagSubmissionResult instance.
        """
        if result.outcome == SubmissionOutcome.ERROR and not result.remote_response_received:
            render_error(
                f"Failed to submit flag for {result.challenge_name}",
                result.error or result.message,
            )
            return

        render_flag_result(
            result.challenge_id,
            result.challenge_name,
            result.success,
            result.message or result.error or "",
            result.correct,
            result.outcome.value,
        )

    def display_bulk_results(
        self,
        results: List[FlagSubmissionResult],
        summary: Dict[str, int],
        show_details: bool = False,
    ) -> None:
        """
        Display bulk submission results.

        Args:
            results:      List of FlagSubmissionResult.
            summary:      Summary dict with counts.
            show_details: Whether to show detailed results for each flag.
        """
        render_bulk_submission_summary(
            summary["total"],
            summary.get("correct", summary.get("successful", 0)),
            summary.get("incorrect", summary.get("failed", 0)),
            summary.get("unprocessed", summary.get("skipped", 0)),
            already_solved=summary.get("already_solved", 0),
            paused=summary.get("paused", 0),
            ratelimited=summary.get("ratelimited", 0),
            errors=summary.get("errors", 0),
            ambiguous=summary.get("ambiguous", 0),
            invalid_rows=summary.get("invalid_rows", 0),
            submitted=summary.get("submitted"),
        )

        if show_details:
            console.print("\n[bold cyan]Detailed Results:[/bold cyan]")
            icon_map = {
                SubmissionOutcome.CORRECT: ("✓", "CORRECT"),
                SubmissionOutcome.ALREADY_SOLVED: ("★", "SOLVED"),
                SubmissionOutcome.INCORRECT: ("✗", "INCORRECT"),
                SubmissionOutcome.PAUSED: ("⏸", "PAUSED"),
                SubmissionOutcome.RATELIMITED: ("⏳", "RATELIMIT"),
                SubmissionOutcome.ERROR: ("⚠", "ERROR"),
                SubmissionOutcome.UNKNOWN: ("?", "UNKNOWN"),
            }
            for result in results:
                status_emoji, status_text = icon_map.get(result.outcome, ("?", "UNKNOWN"))
                detail_msg = _safe_markup_text(result.message or result.error or "")
                console.print(
                    f"  {status_emoji} #{result.challenge_id:3d}: {status_text:9s} | {detail_msg}"
                )
