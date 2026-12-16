"""Reviewed structured JSON output boundary for local informational commands (`T6.3`).

Uses an explicit field allowlist and strict primitive sanitizer (zero Click, Rich,
Pydantic, aiohttp, or sqlite3 dependencies; never serializes `__dict__` or `default=str`).
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from ctfshitcli.models import (
    DoctorReport,
    OfflineChallengeListResult,
    WorkspaceExportResult,
    WorkspaceImportResult,
    WorkspaceStatsReport,
    WorkspaceStatusReport,
)
from ctfshitcli.security import redact_text, sanitize_url

SCHEMA_VERSION = "1.0"
MAX_JSON_OUTPUT_BYTES = 10 * 1024 * 1024

__all__ = [
    "MAX_JSON_OUTPUT_BYTES",
    "SCHEMA_VERSION",
    "emit_json_document",
    "render_json_document",
    "serialize_doctor_report",
    "serialize_export_result",
    "serialize_import_result",
    "serialize_offline_list_report",
    "serialize_stats_report",
    "serialize_status_report",
    "utf8_safe_display",
]


def utf8_safe_display(value: str) -> str:
    """Return a UTF-8-encodable string, escaping POSIX surrogateescape/lone-surrogate code points."""
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        out: List[str] = []
        for ch in value:
            code = ord(ch)
            if 0xDC80 <= code <= 0xDCFF:
                out.append(f"\\x{code - 0xDC00:02x}")
            elif 0xD800 <= code <= 0xDFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(ch)
        return "".join(out)


def _safe_str(value: Any) -> str:
    return redact_text(utf8_safe_display(str(value)))


def _sanitize_primitive(value: Any, *, field_path: str) -> Any:
    """Strictly allow only reviewed JSON primitives and redacted strings."""
    if value is None or isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float is not allowed in JSON output ({field_path}).")
        return value
    if isinstance(value, str):
        return _safe_str(value)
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
            out[_safe_str(k)] = _sanitize_primitive(v, field_path=f"{field_path}.{k}")
        return out
    raise TypeError(f"Unsupported object type in JSON output ({field_path}): {type(value).__name__}")


def _opt_redacted(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    return _safe_str(value)


def _opt_sanitized_url(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    return utf8_safe_display(sanitize_url(utf8_safe_display(value)))


def serialize_doctor_report(report: DoctorReport) -> Dict[str, Any]:
    """Serialize a DoctorReport into the versioned schema_version=1.0 JSON envelope."""
    checks_list: List[Dict[str, Any]] = []
    for chk in report.checks:
        sev = chk.severity.value if hasattr(chk.severity, "value") else str(chk.severity)
        checks_list.append(
            {
                "id": _safe_str(chk.id),
                "title": _safe_str(chk.title),
                "severity": sev,
                "summary": _safe_str(chk.summary),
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
            "app_version": _safe_str(report.app_version),
            "python_version": _safe_str(report.python_version),
            "cwd": _safe_str(report.cwd),
            "workspace_root": _safe_str(report.workspace_root) if report.workspace_root is not None else None,
            "counts": counts,
            "checks": checks_list,
        },
        "warnings": [_safe_str(w) for w in report.warnings],
        "errors": [_safe_str(e) for e in report.errors],
    }


def serialize_status_report(report: WorkspaceStatusReport) -> Dict[str, Any]:
    """Serialize a WorkspaceStatusReport into the versioned schema_version=1.0 JSON envelope."""
    current_challenge: Optional[Dict[str, Any]]
    if report.current_challenge_relpath is not None:
        current_challenge = {
            "relpath": _safe_str(report.current_challenge_relpath),
            "id": report.current_challenge_id,
            "name": _opt_redacted(report.current_challenge_name),
        }
    else:
        current_challenge = None

    local_categories = [
        {
            "category": _safe_str(row.category),
            "total": int(row.total),
            "solved": int(row.solved),
        }
        for row in report.local_categories
    ]

    cache_categories = [
        {
            "category": _safe_str(row.category),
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
                "root": _safe_str(report.workspace_root) if report.workspace_root is not None else None,
                "cwd": _safe_str(report.cwd),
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
        "warnings": [_safe_str(w) for w in report.warnings],
        "errors": [_safe_str(e) for e in report.errors],
    }


def serialize_offline_list_report(
    result: OfflineChallengeListResult,
    *,
    workspace_root: Optional[Path] = None,
    category: Optional[str] = None,
    search: Optional[str] = None,
    solved_filter: Optional[str] = None,
    extra_errors: Sequence[str] = (),
) -> Dict[str, Any]:
    """Serialize an OfflineChallengeListResult into the allowlisted schema_version=1.0 JSON envelope."""
    eff_category = category if category is not None else result.category
    eff_search = search if search is not None else result.search
    eff_solved = solved_filter if solved_filter is not None else result.solved_filter

    errors_list: List[str] = []
    if result.error:
        errors_list.append(_safe_str(result.error))
    for err in extra_errors:
        safe_err = _safe_str(err)
        if safe_err not in errors_list:
            errors_list.append(safe_err)

    warnings_list = [_safe_str(w) for w in result.warnings]

    if result.status in ("missing", "error") or errors_list:
        overall_status = "error"
    elif warnings_list:
        overall_status = "warning"
    else:
        overall_status = "ok"

    meta = result.cache_meta
    cache_available = bool(meta is not None and result.status in ("ok", "empty_snapshot", "empty_filtered"))
    cache_obj = {
        "status": _safe_str(result.cache_status),
        "available": cache_available,
        "last_sync_at": _opt_redacted(meta.last_sync_at) if meta is not None else None,
        "is_stale": meta.is_stale if meta is not None else None,
        "is_legacy": meta.is_legacy if meta is not None else None,
        "event_origin": _opt_sanitized_url(meta.event_origin) if meta is not None else None,
        "event_name": _opt_redacted(meta.event_name) if meta is not None else None,
        "team_state": _opt_redacted(meta.team_state) if meta is not None else None,
    }

    challenges_out: List[Dict[str, Any]] = []
    for ch in result.challenges:
        raw_files = ch.get("files")
        file_count = len(raw_files) if isinstance(raw_files, list) else 0
        raw_sbt = ch.get("solved_by_team")
        solved_by_team: Optional[bool] = raw_sbt if isinstance(raw_sbt, bool) else None
        challenges_out.append(
            {
                "id": int(ch["id"]),
                "name": _safe_str(ch.get("name") or ""),
                "category": _safe_str(ch.get("category") or ""),
                "points": int(ch.get("value") or 0),
                "solved": bool(ch.get("solved_by_me") is True),
                "solved_by_team": solved_by_team,
                "file_count": file_count,
            }
        )

    matched_count = len(challenges_out)
    solved_count = int(result.solved_count)
    return {
        "schema_version": SCHEMA_VERSION,
        "command": "list",
        "status": overall_status,
        "data": {
            "data_source": "offline_cache",
            "workspace_root": _safe_str(workspace_root) if workspace_root is not None else None,
            "filters": {
                "category": _opt_redacted(eff_category),
                "search": _opt_redacted(eff_search),
                "solved": eff_solved if eff_solved is not None else "all",
            },
            "counts": {
                "dataset_total": result.dataset_total_count,
                "matched": matched_count,
                "solved": solved_count,
                "unsolved": max(0, matched_count - solved_count),
                "earned_points": int(result.earned_points),
                "total_points": int(result.total_points),
            },
            "cache": cache_obj,
            "challenges": challenges_out,
        },
        "warnings": warnings_list,
        "errors": errors_list,
    }


def serialize_stats_report(report: WorkspaceStatsReport) -> Dict[str, Any]:
    """Serialize a WorkspaceStatsReport into the allowlisted schema_version=1.0 JSON envelope."""
    overall_status = "error" if report.errors else ("warning" if report.warnings else "ok")
    categories_out: List[Dict[str, Any]] = [
        {
            "category": _safe_str(redact_text(row.category)),
            "total": row.total,
            "completed": row.completed,
            "remaining": row.remaining,
            "completion_pct": row.completion_pct,
            "earned_points": row.earned_points,
            "total_points": row.total_points,
            "local_dirs_total": int(row.local_dirs_total),
            "local_dirs_solved": int(row.local_dirs_solved),
            "source": _safe_str(row.source),
        }
        for row in report.categories
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "command": "stats",
        "status": overall_status,
        "data": {
            "generated_at": _safe_str(report.generated_at),
            "workspace_root": _safe_str(report.workspace_root) if report.workspace_root is not None else None,
            "workspace_available": bool(report.workspace_available),
            "event_name": _opt_redacted(report.event_name),
            "event_origin": _opt_sanitized_url(report.event_origin),
            "data_source": _safe_str(report.data_source),
            "cache": {
                "status": _safe_str(report.cache_status),
                "available": bool(report.cache_available),
                "is_stale": report.cache_is_stale,
                "is_legacy": report.cache_is_legacy,
                "last_sync_at": _opt_redacted(report.cache_last_sync_at),
                "team_state": _opt_redacted(report.team_state),
            },
            "attribution": {
                "individual_attribution_available": bool(report.individual_attribution_available),
            },
            "summary": {
                "total_challenges": report.total_challenges,
                "completed_challenges": report.completed_challenges,
                "remaining_challenges": report.remaining_challenges,
                "completion_pct": report.completion_pct,
                "earned_points": report.earned_points,
                "total_points": report.total_points,
                "points_pct": report.points_pct,
                "points_incomplete": bool(report.points_incomplete),
                "local_challenges_total": report.local_challenges_total,
                "local_challenges_solved": report.local_challenges_solved,
                "workspace_coverage_pct": report.workspace_coverage_pct,
            },
            "data_quality": {
                "duplicate_records_count": int(report.duplicate_records_count),
                "missing_category_count": int(report.missing_category_count),
                "partial_records_count": int(report.partial_records_count),
            },
            "activity": {
                "available": bool(report.activity.available),
                "total_attempts": int(report.activity.total_attempts),
                "accepted_attempts": int(report.activity.accepted_attempts),
                "last_activity_at": _opt_redacted(report.activity.last_activity_at),
                "earliest_activity_at": _opt_redacted(report.activity.earliest_activity_at),
                "challenges_with_history": int(report.activity.challenges_with_history),
                "missing_timestamp_count": int(report.activity.missing_timestamp_count),
            },
            "categories": categories_out,
            "limitations": [_safe_str(item) for item in report.limitations],
        },
        "warnings": [_safe_str(w) for w in report.warnings],
        "errors": [_safe_str(e) for e in report.errors],
    }


def serialize_export_result(result: WorkspaceExportResult) -> Dict[str, Any]:
    """Serialize a WorkspaceExportResult into the allowlisted schema_version=1.0 JSON envelope."""
    overall_status = "error" if result.errors else ("warning" if result.warnings else "ok")
    return {
        "schema_version": SCHEMA_VERSION,
        "command": "export workspace",
        "status": overall_status,
        "data": {
            "format_version": _safe_str(result.format_version),
            "bundle_path": _safe_str(result.bundle_path),
            "workspace_root": _safe_str(result.workspace_root),
            "dry_run": bool(result.dry_run),
            "total_bytes": int(result.total_bytes),
            "skipped_entries": int(result.skipped_entries),
            "files_included": [
                {
                    "arcname": _safe_str(entry.arcname),
                    "size_bytes": int(entry.size_bytes),
                    "sha256": _safe_str(entry.sha256),
                    "kind": _safe_str(entry.kind),
                }
                for entry in result.files_included
            ],
        },
        "warnings": [_safe_str(w) for w in result.warnings],
        "errors": [_safe_str(e) for e in result.errors],
    }


def serialize_import_result(result: WorkspaceImportResult) -> Dict[str, Any]:
    """Serialize a WorkspaceImportResult into the allowlisted schema_version=1.0 JSON envelope."""
    overall_status = "error" if result.errors else ("warning" if result.warnings else "ok")
    return {
        "schema_version": SCHEMA_VERSION,
        "command": "import workspace",
        "status": overall_status,
        "data": {
            "format_version": _safe_str(result.format_version),
            "bundle_path": _safe_str(result.bundle_path),
            "destination_root": _safe_str(result.destination_root),
            "dry_run": bool(result.dry_run),
            "files_written": int(result.files_written),
            "conflicts": [_safe_str(c) for c in result.conflicts],
            "files_planned": [
                {
                    "arcname": _safe_str(entry.arcname),
                    "size_bytes": int(entry.size_bytes),
                    "sha256": _safe_str(entry.sha256),
                    "kind": _safe_str(entry.kind),
                }
                for entry in result.files_planned
            ],
        },
        "warnings": [_safe_str(w) for w in result.warnings],
        "errors": [_safe_str(e) for e in result.errors],
    }


def render_json_document(payload: Mapping[str, Any]) -> str:
    """Render an allowlisted JSON payload as a single UTF-8 document within MAX_JSON_OUTPUT_BYTES."""
    rendered = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)
    encoded_len = len(rendered.encode("utf-8"))
    if encoded_len + 1 > MAX_JSON_OUTPUT_BYTES:
        raise ValueError(
            f"JSON output exceeds maximum size limit ({encoded_len + 1} > {MAX_JSON_OUTPUT_BYTES} bytes)."
        )
    return rendered


def emit_json_document(payload: Mapping[str, Any]) -> None:
    """Write a single UTF-8 JSON document to stdout with zero Rich/ANSI contamination."""
    document = render_json_document(payload) + "\n"
    encoded = document.encode("utf-8")
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        sys.stdout.flush()
        buffer.write(encoded)
        buffer.flush()
    else:
        sys.stdout.write(document)
        sys.stdout.flush()
