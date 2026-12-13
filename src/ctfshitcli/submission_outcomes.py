"""
Shared Normalized Submission Outcome Contract (T3.1).

Provides deterministic classification of CTFd flag submission responses and
API exceptions, distinguishing confirmed acceptance, already-solved state,
definite rejection, and indeterminate/ambiguous outcomes.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional, Sequence

from ctfshitcli.api_client import (
    AmbiguousRequestError,
    APIError,
    AuthenticationError,
    NotFoundError,
    RateLimitError,
    ResponseValidationError,
    ServerError,
)
from ctfshitcli.security import redact_text

EXIT_OK = 0
EXIT_NOT_ACCEPTED = 1
EXIT_RATE_LIMITED_OR_PAUSED = 3
EXIT_API_ERROR = 4
EXIT_AMBIGUOUS = 5


class SubmissionOutcome(str, Enum):
    """Canonical normalized outcomes for a flag submission attempt."""

    CORRECT = "correct"
    INCORRECT = "incorrect"
    ALREADY_SOLVED = "already_solved"
    PAUSED = "paused"
    RATELIMITED = "ratelimited"
    ERROR = "error"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class NormalizedSubmissionOutcome:
    """Normalized submission outcome with explicit remote/terminal semantics."""

    outcome: SubmissionOutcome
    raw_status: Optional[str]
    message: str
    remote_response_received: bool
    accepted: bool
    already_solved: bool
    definite_rejection: bool
    indeterminate: bool
    terminal: bool
    error: Optional[str] = None
    retry_after: Optional[float] = None


def _scrub_sensitive_values(
    text: str,
    sensitive_values: Optional[Sequence[str]] = None,
) -> str:
    """Redact generic secrets and any explicit sensitive values (e.g. submitted flag, token)."""
    cleaned = redact_text(text)
    if sensitive_values:
        for secret in sorted(
            {s for s in sensitive_values if isinstance(s, str) and s},
            key=len,
            reverse=True,
        ):
            if secret in cleaned:
                cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _safe_message(
    raw: Any,
    fallback: str,
    sensitive_values: Optional[Sequence[str]] = None,
) -> str:
    if isinstance(raw, str):
        cleaned = _scrub_sensitive_values(raw, sensitive_values).strip()
        if cleaned:
            return cleaned
    return fallback


def normalize_submission_response(
    response: Any,
    *,
    sensitive_values: Optional[Sequence[str]] = None,
) -> NormalizedSubmissionOutcome:
    """Normalize a POST /api/v1/challenges/attempt JSON response dictionary."""
    if not isinstance(response, dict):
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.UNKNOWN,
            raw_status=None,
            message="Unexpected non-object submission response from CTFd.",
            remote_response_received=False,
            accepted=False,
            already_solved=False,
            definite_rejection=False,
            indeterminate=True,
            terminal=False,
            error="Unexpected non-object submission response",
        )

    success = response.get("success")
    if success is not None and not isinstance(success, bool):
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.UNKNOWN,
            raw_status=None,
            message="Invalid 'success' field in submission response.",
            remote_response_received=True,
            accepted=False,
            already_solved=False,
            definite_rejection=False,
            indeterminate=True,
            terminal=False,
            error="Invalid 'success' field in submission response",
        )

    data = response.get("data")
    if "data" not in response and success is False:
        msg = _safe_message(
            response.get("message"),
            "Submission rejected by CTFd.",
            sensitive_values=sensitive_values,
        )
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.ERROR,
            raw_status=None,
            message=msg,
            remote_response_received=True,
            accepted=False,
            already_solved=False,
            definite_rejection=True,
            indeterminate=False,
            terminal=False,
            error=msg,
        )

    if not isinstance(data, dict):
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.UNKNOWN,
            raw_status=None,
            message="Missing or non-object 'data' field in submission response.",
            remote_response_received=True,
            accepted=False,
            already_solved=False,
            definite_rejection=False,
            indeterminate=True,
            terminal=False,
            error="Missing or non-object 'data' field in submission response",
        )

    raw_status_val = data.get("status")
    if not isinstance(raw_status_val, str) or not raw_status_val.strip():
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.UNKNOWN,
            raw_status=None,
            message=_safe_message(
                data.get("message", response.get("message")),
                "Submission response did not include a valid status.",
                sensitive_values=sensitive_values,
            ),
            remote_response_received=True,
            accepted=False,
            already_solved=False,
            definite_rejection=False,
            indeterminate=True,
            terminal=False,
            error="Missing or invalid submission status",
        )

    raw_status = raw_status_val.strip()
    norm_status = raw_status.lower()
    recognized_statuses = {
        "correct",
        "already_solved",
        "incorrect",
        "paused",
        "ratelimited",
        "rate_limited",
    }
    if norm_status not in recognized_statuses:
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.UNKNOWN,
            raw_status=None,
            message=_safe_message(
                data.get("message", response.get("message")),
                "Unrecognized submission status.",
                sensitive_values=sensitive_values,
            ),
            remote_response_received=True,
            accepted=False,
            already_solved=False,
            definite_rejection=False,
            indeterminate=True,
            terminal=False,
            error="Unrecognized submission status",
        )

    fallback_msg = f"Submission status: {norm_status}"
    message = _safe_message(
        data.get("message", response.get("message")),
        fallback_msg,
        sensitive_values=sensitive_values,
    )

    if norm_status == "correct":
        if success is not True:
            return NormalizedSubmissionOutcome(
                outcome=SubmissionOutcome.UNKNOWN,
                raw_status=raw_status,
                message=message,
                remote_response_received=True,
                accepted=False,
                already_solved=False,
                definite_rejection=False,
                indeterminate=True,
                terminal=False,
                error="Conflicting 'success' and 'status=correct' fields",
            )
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.CORRECT,
            raw_status=raw_status,
            message=message,
            remote_response_received=True,
            accepted=True,
            already_solved=False,
            definite_rejection=False,
            indeterminate=False,
            terminal=True,
        )

    if norm_status == "already_solved":
        if success is not True:
            return NormalizedSubmissionOutcome(
                outcome=SubmissionOutcome.UNKNOWN,
                raw_status=raw_status,
                message=message,
                remote_response_received=True,
                accepted=False,
                already_solved=False,
                definite_rejection=False,
                indeterminate=True,
                terminal=False,
                error="Conflicting 'success' and 'status=already_solved' fields",
            )
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.ALREADY_SOLVED,
            raw_status=raw_status,
            message=message,
            remote_response_received=True,
            accepted=False,
            already_solved=True,
            definite_rejection=False,
            indeterminate=False,
            terminal=True,
        )

    if norm_status == "incorrect":
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.INCORRECT,
            raw_status=raw_status,
            message=message,
            remote_response_received=True,
            accepted=False,
            already_solved=False,
            definite_rejection=True,
            indeterminate=False,
            terminal=False,
        )

    if norm_status == "paused":
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.PAUSED,
            raw_status=raw_status,
            message=message,
            remote_response_received=True,
            accepted=False,
            already_solved=False,
            definite_rejection=True,
            indeterminate=False,
            terminal=False,
        )

    if norm_status in ("ratelimited", "rate_limited"):
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.RATELIMITED,
            raw_status=norm_status,
            message=message,
            remote_response_received=True,
            accepted=False,
            already_solved=False,
            definite_rejection=True,
            indeterminate=False,
            terminal=False,
        )

    return NormalizedSubmissionOutcome(  # pragma: no cover - defensive fallback
        outcome=SubmissionOutcome.UNKNOWN,
        raw_status=None,
        message="Unrecognized submission status.",
        remote_response_received=True,
        accepted=False,
        already_solved=False,
        definite_rejection=False,
        indeterminate=True,
        terminal=False,
        error="Unrecognized submission status",
    )


def classify_submission_exception(
    exc: Exception,
    *,
    sensitive_values: Optional[Sequence[str]] = None,
) -> NormalizedSubmissionOutcome:
    """Classify an API/transport exception during flag submission conservatively."""
    msg = _scrub_sensitive_values(str(exc), sensitive_values) or type(exc).__name__

    if isinstance(exc, RateLimitError):
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.RATELIMITED,
            raw_status="ratelimited",
            message=msg,
            remote_response_received=True,
            accepted=False,
            already_solved=False,
            definite_rejection=True,
            indeterminate=False,
            terminal=False,
            error=msg,
            retry_after=exc.retry_after,
        )

    if isinstance(exc, (AmbiguousRequestError, ServerError, ResponseValidationError)):
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.UNKNOWN,
            raw_status="unknown",
            message=msg,
            remote_response_received=False,
            accepted=False,
            already_solved=False,
            definite_rejection=False,
            indeterminate=True,
            terminal=False,
            error=msg,
        )

    if isinstance(exc, (AuthenticationError, NotFoundError)):
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.ERROR,
            raw_status="error",
            message=msg,
            remote_response_received=True,
            accepted=False,
            already_solved=False,
            definite_rejection=True,
            indeterminate=False,
            terminal=False,
            error=msg,
        )

    if isinstance(exc, APIError):
        status_code = getattr(exc, "status_code", None)
        is_definite_4xx = (
            isinstance(status_code, int)
            and not isinstance(status_code, bool)
            and 400 <= status_code < 500
        )
        return NormalizedSubmissionOutcome(
            outcome=SubmissionOutcome.ERROR,
            raw_status="error",
            message=msg,
            remote_response_received=is_definite_4xx,
            accepted=False,
            already_solved=False,
            definite_rejection=is_definite_4xx,
            indeterminate=not is_definite_4xx,
            terminal=False,
            error=msg,
        )

    return NormalizedSubmissionOutcome(
        outcome=SubmissionOutcome.UNKNOWN,
        raw_status="unknown",
        message=msg,
        remote_response_received=False,
        accepted=False,
        already_solved=False,
        definite_rejection=False,
        indeterminate=True,
        terminal=False,
        error=msg,
    )


def submit_exit_code(outcome: SubmissionOutcome) -> int:
    """Map a single submission outcome to its CLI exit status."""
    if outcome in (SubmissionOutcome.CORRECT, SubmissionOutcome.ALREADY_SOLVED):
        return EXIT_OK
    if outcome == SubmissionOutcome.INCORRECT:
        return EXIT_NOT_ACCEPTED
    if outcome in (SubmissionOutcome.PAUSED, SubmissionOutcome.RATELIMITED):
        return EXIT_RATE_LIMITED_OR_PAUSED
    if outcome == SubmissionOutcome.ERROR:
        return EXIT_API_ERROR
    return EXIT_AMBIGUOUS


def bulk_exit_code(summary: Dict[str, int]) -> int:
    """Map a bulk submission summary to its CLI exit status."""
    if summary.get("errors", 0) > 0 or summary.get("unprocessed", 0) > 0:
        return EXIT_API_ERROR
    if summary.get("ambiguous", 0) > 0:
        return EXIT_AMBIGUOUS
    if summary.get("ratelimited", 0) > 0 or summary.get("paused", 0) > 0:
        return EXIT_RATE_LIMITED_OR_PAUSED
    if (
        summary.get("incorrect", 0) > 0
        and summary.get("correct", 0) == 0
        and summary.get("already_solved", 0) == 0
    ):
        return EXIT_NOT_ACCEPTED
    return EXIT_OK
