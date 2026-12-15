"""Reviewed structured JSON output boundary for local informational commands (`T6.3`).

Uses an explicit field allowlist and strict primitive sanitizer (zero Click, Rich,
Pydantic, aiohttp, or sqlite3 dependencies; never serializes `__dict__` or `default=str`).
"""

from __future__ import annotations

import json
import math
import sys
from typing import Any, Dict, List, Mapping, Optional

from ctfshitcli.models import DoctorReport, WorkspaceStatusReport
from ctfshitcli.security import redact_text, sanitize_url

SCHEMA_VERSION = "1.0"

__all__ = [
    "SCHEMA_VERSION",
    "emit_json_document",
    "render_json_document",
    "serialize_doctor_report",
    "serialize_status_report",
]


def _sanitize_primitive(value: Any, *, field_path: str) -> Any:
    """Strictly allow only reviewed JSON primitives and redacted strings."""
    if value is None or isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float is not allowed in JSON output ({field_path}).")
        return value
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_primitive(item, field_path=f"{field_path}[{idx}]")
            for idx, item in enumerate(value)
        ]
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"Non-string JSON object key in {field_path}: {type(k).__name__}")
            out[k] = _sanitize_primitive(v, field_path=f"{field_path}.{k}")
        return out
    raise TypeError(f"Unsupported object type in JSON output ({field_path}): {type(value).__name__}")


def _opt_redacted(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    return redact_text(value)


def _opt_sanitized_url(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    return sanitize_url(value)


def serialize_doctor_report(report: DoctorReport) -> Dict[str, Any]:
    """Serialize a DoctorReport into the versioned schema_version=1.0 JSON envelope."""
    checks_list: List[Dict[str, Any]] = []
    for chk in report.checks:
        sev = chk.severity.value if hasattr(chk.severity, "value") else str(chk.severity)
        checks_list.append(
            {
                "id": str(chk.id),
                "title": redact_text(chk.title),
                "severity": sev,
                "summary": redact_text(chk.summary),
                "remediation": _opt_redacted(chk.remediation),
                "details": _sanitize_primitive(chk.details, field_path=f"checks.{chk.id}.details"),
            }
        )

    counts = {
        "pass": int(report.counts.get("pass", 0)),
        "warning": int(report.counts.get("warning", 0)),
        "fail": int(report.counts.get("fail", 0)),
        "not_applicable": int(report.counts.get("not_applicable", 0)),
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "command": "doctor",
        "status": str(report.overall_status),
        "data": {
            "app_version": str(report.app_version),
            "python_version": str(report.python_version),
            "cwd": redact_text(str(report.cwd)),
            "workspace_root": redact_text(str(report.workspace_root)) if report.workspace_root is not None else None,
            "counts": counts,
            "checks": checks_list,
        },
        "warnings": [redact_text(w) for w in report.warnings],
        "errors": [redact_text(e) for e in report.errors],
    }


def serialize_status_report(report: WorkspaceStatusReport) -> Dict[str, Any]:
    """Serialize a WorkspaceStatusReport into the versioned schema_version=1.0 JSON envelope."""
    current_challenge: Optional[Dict[str, Any]]
    if report.current_challenge_relpath is not None:
        current_challenge = {
            "relpath": redact_text(report.current_challenge_relpath),
            "id": report.current_challenge_id,
            "name": _opt_redacted(report.current_challenge_name),
        }
    else:
        current_challenge = None

    local_categories = [
        {
            "category": redact_text(row.category),
            "total": int(row.total),
            "solved": int(row.solved),
        }
        for row in report.local_categories
    ]

    cache_categories = [
        {
            "category": redact_text(row.category),
            "total": int(row.total),
            "solved": int(row.solved),
            "points": int(row.points),
        }
        for row in report.cache_categories
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "command": "status",
        "status": str(report.status),
        "data": {
            "data_source": "local_only",
            "workspace": {
                "found": bool(report.workspace_found),
                "root": redact_text(str(report.workspace_root)) if report.workspace_root is not None else None,
                "cwd": redact_text(str(report.cwd)),
                "current_challenge": current_challenge,
            },
            "config": {
                "available": bool(report.config_available),
                "valid": report.config_valid,
                "source": str(report.config_source),
                "event_name": _opt_redacted(report.event_name),
                "event_origin": _opt_sanitized_url(report.event_origin),
            },
            "local_challenges": {
                "available": bool(report.local_challenges_available),
                "total": report.local_challenges_total,
                "solved": report.local_challenges_solved,
                "unsolved": report.local_challenges_unsolved,
                "metadata_errors": int(report.local_metadata_errors),
                "truncated": bool(report.local_scan_truncated),
                "categories": local_categories,
            },
            "cache": {
                "status": str(report.cache_status),
                "available": bool(report.cache_available),
                "total": report.cache_challenges_total,
                "solved": report.cache_challenges_solved,
                "earned_points": report.cache_earned_points,
                "total_points": report.cache_total_points,
                "last_sync_at": _opt_redacted(report.cache_last_sync_at),
                "is_stale": report.cache_is_stale,
                "is_legacy": report.cache_is_legacy,
                "event_origin": _opt_sanitized_url(report.cache_event_origin),
                "event_name": _opt_redacted(report.cache_event_name),
                "team_state": _opt_redacted(report.cache_team_state),
                "categories": cache_categories,
            },
        },
        "warnings": [redact_text(w) for w in report.warnings],
        "errors": [redact_text(e) for e in report.errors],
    }


def render_json_document(payload: Mapping[str, Any]) -> str:
    """Render an allowlisted JSON payload as a single UTF-8 document."""
    return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)


def emit_json_document(payload: Mapping[str, Any]) -> None:
    """Write a single UTF-8 JSON document to stdout with zero Rich/ANSI contamination."""
    document = render_json_document(payload) + "\n"
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        sys.stdout.flush()
        buffer.write(document.encode("utf-8"))
        buffer.flush()
    else:
        sys.stdout.write(document)
        sys.stdout.flush()
