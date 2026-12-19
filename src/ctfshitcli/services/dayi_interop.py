"""Read-only DayiStegoSolver ``report-v1.json`` interoperability reader (``T7.4``).

This module provides a strictly read-only, offline, non-executing reader for
local ``report-v1.json`` files produced by DayiStegoSolver. It never launches
external tools, never executes embedded commands, and never exposes raw flag
strings, stdout/stderr, or command lines in its returned summary.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from ctfshitcli.output_json import utf8_safe_display
from ctfshitcli.security import read_safe_json_file, redact_text, strip_control_chars

__all__ = [
    "DAYI_INTEROP_CONTRACT",
    "DAYI_SUPPORTED_SCHEMA_VERSIONS",
    "DayiInteropLimits",
    "DayiReportSummary",
    "load_dayi_report_summary",
]

DAYI_SUPPORTED_SCHEMA_VERSIONS: Tuple[int, ...] = (1,)

DAYI_INTEROP_CONTRACT: Dict[str, Any] = {
    "partner_project": "DayiStegoSolver",
    "supported_schema_versions": list(DAYI_SUPPORTED_SCHEMA_VERSIONS),
    "format": "report-v1.json",
    "mode": "read_only_local_import",
    "auto_launch_supported": False,
    "command_execution_supported": False,
    "exposes_raw_flags": False,
}

_REQUIRED_TOP_LEVEL_KEYS: Tuple[str, ...] = (
    "schema_version",
    "full_scan",
    "meta",
    "all_flags_found",
    "flag_attribution",
    "artifacts_found",
    "retained_workspace",
    "scan_status",
    "plugins_not_run",
    "analysis_limits",
    "tool_results",
)

_REQUIRED_META_KEYS: Tuple[str, ...] = (
    "tool",
    "target_file",
    "flag_pattern",
    "flag_pattern_source",
    "wordlist",
    "started_at",
    "finished_at",
)

_ALLOWED_SCAN_STATUSES = frozenset({"completed", "early_stopped", "cancelled", "failed"})
_MAX_SUMMARY_REDACTION_WORK = 128 * 1024 * 1024


@dataclass(frozen=True)
class DayiInteropLimits:
    """Resource limits enforced when reading local DayiStegoSolver reports."""

    max_bytes: int = 2 * 1024 * 1024
    max_items_per_list: int = 1000
    max_unique_labels: int = 64


@dataclass(frozen=True)
class DayiReportSummary:
    """Sanitized, non-secret summary of a local DayiStegoSolver v1 report."""

    schema_version: int
    tool_name: str
    target_name: str
    scan_status: Optional[str]
    full_scan: Optional[bool]
    started_at: Optional[str]
    finished_at: Optional[str]
    flags_found_count: int
    artifacts_count: int
    artifact_kinds: Tuple[str, ...]
    tool_results_count: int
    tools_executed: Tuple[str, ...]
    plugins_not_run_count: int
    analysis_limits_count: int
    has_retained_workspace: bool
    target_integrity_status: Optional[str]
    target_sha256: Optional[str]
    target_size_bytes: Optional[int]
    source_path: str

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a stable JSON-safe dictionary with zero secret leakage."""
        return {
            "schema_version": self.schema_version,
            "tool_name": self.tool_name,
            "target_name": self.target_name,
            "scan_status": self.scan_status,
            "full_scan": self.full_scan,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "flags_found_count": self.flags_found_count,
            "artifacts_count": self.artifacts_count,
            "artifact_kinds": list(self.artifact_kinds),
            "tool_results_count": self.tool_results_count,
            "tools_executed": list(self.tools_executed),
            "plugins_not_run_count": self.plugins_not_run_count,
            "analysis_limits_count": self.analysis_limits_count,
            "has_retained_workspace": self.has_retained_workspace,
            "target_integrity_status": self.target_integrity_status,
            "target_sha256": self.target_sha256,
            "target_size_bytes": self.target_size_bytes,
            "source_path": self.source_path,
        }


def _clean_text(value: Any, *, default: str = "") -> str:
    if not isinstance(value, str):
        return default
    cleaned = utf8_safe_display(strip_control_chars(value)).strip()
    return cleaned if cleaned else default


def _clean_optional_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Expected string or null, got {type(value).__name__}.")
    cleaned = utf8_safe_display(strip_control_chars(value)).strip()
    return cleaned or None


def _extract_unique_labels(
    items: Iterable[Any],
    keys: Tuple[str, ...],
    *,
    limit: int,
    clean_label: Callable[[Any], str],
) -> Tuple[str, ...]:
    if limit <= 0:
        return ()
    labels: List[str] = []
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        label = ""
        for key in keys:
            raw = item.get(key)
            if isinstance(raw, str) and raw.strip():
                label = clean_label(raw)
                break
        if label and label not in seen:
            seen.add(label)
            labels.append(label)
            if len(labels) >= limit:
                break
    return tuple(sorted(labels))


def _collect_report_flags(payload: Dict[str, Any], *, limit: int) -> Set[str]:
    flags: Set[str] = set()
    pending: List[Any] = [payload]

    def record(value: Any) -> None:
        normalized = _clean_text(value)
        if normalized:
            flags.add(normalized)
            if len(flags) > limit:
                raise ValueError("DayiStegoSolver report contains too many distinct flag values to summarize safely.")

    while pending:
        item = pending.pop()
        if isinstance(item, list):
            pending.extend(value for value in item if isinstance(value, (dict, list)))
            continue
        for key, value in item.items():
            if key in ("all_flags_found", "flags_found") and isinstance(value, list):
                for flag in value:
                    record(flag)
            elif key == "flag_attribution" and isinstance(value, dict):
                for flag in value:
                    record(flag)
            elif key in ("extracted_flags", "stream_flags") and isinstance(value, dict):
                for entries in value.values():
                    if isinstance(entries, list):
                        for flag in entries:
                            record(flag)
            elif key == "flag":
                record(value)
            if isinstance(value, (dict, list)):
                pending.append(value)
    return flags


def load_dayi_report_summary(
    report_path: Path,
    *,
    limits: Optional[DayiInteropLimits] = None,
) -> DayiReportSummary:
    """Load and validate a local DayiStegoSolver ``report-v1.json`` file.

    Raises ``FileNotFoundError`` if the path does not exist, or ``ValueError``
    if the file is unsafe (symlink/hardlink/oversized), malformed, or uses an
    unsupported ``schema_version``.
    """
    active_limits = limits or DayiInteropLimits()
    payload = read_safe_json_file(
        report_path,
        max_bytes=active_limits.max_bytes,
        reject_hardlinks=True,
    )

    if not isinstance(payload, dict):
        raise ValueError("DayiStegoSolver report root must be a JSON object.")

    schema_version = payload.get("schema_version")
    if isinstance(schema_version, bool) or not isinstance(schema_version, int):
        raise ValueError("DayiStegoSolver report 'schema_version' must be an integer.")
    if schema_version not in DAYI_SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError(
            f"Unsupported DayiStegoSolver report schema_version: {schema_version} "
            f"(supported: {', '.join(str(v) for v in DAYI_SUPPORTED_SCHEMA_VERSIONS)})."
        )

    missing_top = [k for k in _REQUIRED_TOP_LEVEL_KEYS if k not in payload]
    if missing_top:
        raise ValueError(
            "DayiStegoSolver report missing required keys: " + ", ".join(missing_top)
        )

    meta = payload["meta"]
    if not isinstance(meta, dict):
        raise ValueError("DayiStegoSolver report 'meta' must be an object.")
    missing_meta = [k for k in _REQUIRED_META_KEYS if k not in meta]
    if missing_meta:
        raise ValueError(
            "DayiStegoSolver report 'meta' missing required keys: " + ", ".join(missing_meta)
        )

    full_scan = payload["full_scan"]
    if full_scan is not None and not isinstance(full_scan, bool):
        raise ValueError("DayiStegoSolver report 'full_scan' must be boolean or null.")

    scan_status = _clean_optional_text(payload["scan_status"])
    if scan_status is not None and scan_status not in _ALLOWED_SCAN_STATUSES:
        raise ValueError("Unsupported DayiStegoSolver scan_status.")

    for list_key in ("all_flags_found", "artifacts_found", "analysis_limits", "tool_results"):
        val = payload[list_key]
        if not isinstance(val, list):
            raise ValueError(f"DayiStegoSolver report '{list_key}' must be an array.")
        if len(val) > active_limits.max_items_per_list:
            raise ValueError(
                f"DayiStegoSolver report '{list_key}' exceeds item limit "
                f"({len(val)} > {active_limits.max_items_per_list})."
            )

    if not isinstance(payload["flag_attribution"], dict):
        raise ValueError("DayiStegoSolver report 'flag_attribution' must be an object.")
    if len(payload["flag_attribution"]) > active_limits.max_items_per_list:
        raise ValueError("DayiStegoSolver report 'flag_attribution' exceeds item limit.")

    known_flags = _collect_report_flags(payload, limit=active_limits.max_items_per_list)
    remaining_work = _MAX_SUMMARY_REDACTION_WORK

    def contains_known_flag(text: str) -> bool:
        nonlocal remaining_work
        remaining_work -= len(text) * len(known_flags)
        if remaining_work < 0:
            raise ValueError("DayiStegoSolver summary exceeds the redaction work limit.")
        return any(flag in text for flag in known_flags)

    def clean_metadata(value: Any, *, default: str = "") -> str:
        cleaned = _clean_text(value, default=default)
        if contains_known_flag(cleaned):
            return ""
        safe = redact_text(cleaned)
        return "" if safe != cleaned and contains_known_flag(safe) else safe

    plugins_not_run = payload["plugins_not_run"]
    if plugins_not_run is not None:
        if not isinstance(plugins_not_run, list):
            raise ValueError("DayiStegoSolver report 'plugins_not_run' must be an array or null.")
        if len(plugins_not_run) > active_limits.max_items_per_list:
            raise ValueError(
                "DayiStegoSolver report 'plugins_not_run' exceeds item limit "
                f"({len(plugins_not_run)} > {active_limits.max_items_per_list})."
            )

    retained_workspace = payload["retained_workspace"]
    if retained_workspace is not None and not isinstance(retained_workspace, str):
        raise ValueError("DayiStegoSolver report 'retained_workspace' must be string or null.")

    raw_target = meta.get("target_file")
    target_path = strip_control_chars(raw_target).strip() if isinstance(raw_target, str) else ""
    windows_target = PureWindowsPath(target_path)
    use_windows_path = not target_path.startswith("/") and ("\\" in target_path or bool(windows_target.drive))
    target_name = windows_target.name if use_windows_path else PurePosixPath(target_path).name

    target_integrity = meta.get("target_integrity")
    integrity_status: Optional[str] = None
    target_sha256: Optional[str] = None
    target_size_bytes: Optional[int] = None
    if isinstance(target_integrity, dict):
        integrity_status = clean_metadata(_clean_optional_text(target_integrity.get("status"))) or None
        candidate_digest = clean_metadata(_clean_optional_text(target_integrity.get("sha256")))
        if re.fullmatch(r"[0-9A-Fa-f]{64}", candidate_digest):
            target_sha256 = candidate_digest
        raw_size = target_integrity.get("size_bytes")
        if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size >= 0:
            target_size_bytes = raw_size

    return DayiReportSummary(
        schema_version=schema_version,
        tool_name=clean_metadata(meta.get("tool"), default="dayi-stego-solver"),
        target_name=clean_metadata(target_name, default="unknown"),
        scan_status=clean_metadata(scan_status) or None,
        full_scan=full_scan,
        started_at=clean_metadata(_clean_optional_text(meta.get("started_at"))) or None,
        finished_at=clean_metadata(_clean_optional_text(meta.get("finished_at"))) or None,
        flags_found_count=len(payload["all_flags_found"]),
        artifacts_count=len(payload["artifacts_found"]),
        artifact_kinds=_extract_unique_labels(
            payload["artifacts_found"],
            ("kind", "type", "category"),
            limit=active_limits.max_unique_labels,
            clean_label=clean_metadata,
        ),
        tool_results_count=len(payload["tool_results"]),
        tools_executed=_extract_unique_labels(
            payload["tool_results"],
            ("tool", "name", "plugin"),
            limit=active_limits.max_unique_labels,
            clean_label=clean_metadata,
        ),
        plugins_not_run_count=len(plugins_not_run) if plugins_not_run is not None else 0,
        analysis_limits_count=len(payload["analysis_limits"]),
        has_retained_workspace=bool(retained_workspace and retained_workspace.strip()),
        target_integrity_status=integrity_status,
        target_sha256=target_sha256,
        target_size_bytes=target_size_bytes,
        source_path=clean_metadata(report_path.name, default="report-v1.json"),
    )
