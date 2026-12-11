#!/usr/bin/env python3
"""
Deterministic diagnostic baseline checker for Ruff and Pyright.

Compares current static-analysis diagnostics against a committed baseline
using normalized repo-relative POSIX paths and exact duplicate counts so
line-number shifts do not cause false failures, while new diagnostics,
duplicate increases, or equal-count swaps fail with exit code 1.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

DiagnosticKey = Tuple[str, str, str, str]

_SUPPORTED_TOOLS = ("ruff", "pyright")
_DEFAULT_TARGETS = ["main.py", "csl_ctf_entry.py", "src", "tests", "scripts"]
_WS_RE = re.compile(r"\s+")


def normalize_path(raw_path: str, repo_root: Path) -> str:
    """Normalize a diagnostic file path to a POSIX path relative to repo_root."""
    p = Path(raw_path)
    root_resolved = repo_root.resolve()
    try:
        if p.is_absolute():
            rel = p.resolve().relative_to(root_resolved)
        else:
            rel = (root_resolved / p).resolve().relative_to(root_resolved)
        return rel.as_posix()
    except ValueError:
        return p.as_posix().lstrip("./")


def normalize_message(message: str) -> str:
    """Collapse whitespace/newlines in diagnostic messages for stable matching."""
    return _WS_RE.sub(" ", message).strip()


def parse_ruff_diagnostics(payload: Any, repo_root: Path) -> Counter[DiagnosticKey]:
    """Parse `ruff check --output-format=json` output into a Counter of keys."""
    if not isinstance(payload, list):
        raise ValueError("Ruff JSON output must be a list.")
    counts: Counter[DiagnosticKey] = Counter()
    for item in payload:
        if not isinstance(item, dict):
            raise ValueError("Ruff diagnostic entry must be an object.")
        filename = item.get("filename")
        code = item.get("code")
        message = item.get("message")
        if not isinstance(filename, str) or not isinstance(code, str) or not isinstance(message, str):
            raise ValueError("Ruff diagnostic entry missing required fields.")
        key: DiagnosticKey = (
            "ruff",
            normalize_path(filename, repo_root),
            code,
            normalize_message(message),
        )
        counts[key] += 1
    return counts


def parse_pyright_diagnostics(payload: Any, repo_root: Path) -> Counter[DiagnosticKey]:
    """Parse `pyright --outputjson` output into a Counter of keys."""
    if not isinstance(payload, dict) or "generalDiagnostics" not in payload:
        raise ValueError("Pyright JSON output missing 'generalDiagnostics'.")
    diags = payload["generalDiagnostics"]
    if not isinstance(diags, list):
        raise ValueError("Pyright 'generalDiagnostics' must be a list.")
    counts: Counter[DiagnosticKey] = Counter()
    for item in diags:
        if not isinstance(item, dict):
            raise ValueError("Pyright diagnostic entry must be an object.")
        severity = item.get("severity", "error")
        if severity not in ("error", "warning"):
            continue
        file_path = item.get("file")
        rule = item.get("rule") or severity
        message = item.get("message")
        if not isinstance(file_path, str) or not isinstance(rule, str) or not isinstance(message, str):
            raise ValueError("Pyright diagnostic entry missing required fields.")
        key: DiagnosticKey = (
            "pyright",
            normalize_path(file_path, repo_root),
            rule,
            normalize_message(message),
        )
        counts[key] += 1
    return counts


def run_tool(tool: str, targets: List[str], repo_root: Path) -> Any:
    """Execute ruff or pyright with JSON output and return parsed JSON."""
    if not targets:
        raise ValueError("At least one source target is required.")
    for target in targets:
        target_path = Path(target)
        resolved = target_path if target_path.is_absolute() else (repo_root / target_path)
        if not resolved.exists():
            raise FileNotFoundError(f"Required source target not found: {target}")

    if tool == "ruff":
        cmd = ["ruff", "check", "--output-format=json", *targets]
        valid_rcs = (0, 1)
    elif tool == "pyright":
        cmd = ["pyright", "--outputjson", *targets]
        valid_rcs = (0, 1)
    else:
        raise ValueError(f"Unsupported tool: {tool}")

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        raise RuntimeError(f"Failed to execute {tool}: {exc}") from exc

    if proc.returncode not in valid_rcs:
        raise RuntimeError(
            f"{tool} exited with unexpected code {proc.returncode}: {proc.stderr.strip()}"
        )

    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{tool} produced invalid JSON: {exc}") from exc


def _validate_tool_section(entries: Any, tool: str) -> Counter[DiagnosticKey]:
    """Validate one tool's baseline entries and return a Counter of keys."""
    if not isinstance(entries, list):
        raise ValueError(f"Baseline section for '{tool}' must be a list.")

    counts: Counter[DiagnosticKey] = Counter()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid baseline entry in '{tool}' section.")
        path = entry.get("path")
        rule = entry.get("rule")
        message = entry.get("message")
        count = entry.get("count")
        if (
            not isinstance(path, str)
            or not isinstance(rule, str)
            or not isinstance(message, str)
            or isinstance(count, bool)
            or not isinstance(count, int)
            or count < 1
        ):
            raise ValueError(f"Malformed baseline entry: {entry!r}")
        counts[(tool, path, rule, message)] += count
    return counts


def _load_baseline_document(baseline_path: Path) -> Dict[str, List[Dict[str, Any]]]:
    """Load and strictly validate the full baseline JSON document."""
    if not os.path.lexists(baseline_path):
        raise FileNotFoundError(f"Baseline file not found: {baseline_path}")
    if not baseline_path.is_file():
        raise ValueError(f"Baseline path is not a regular file: {baseline_path}")
    try:
        raw = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid or unreadable baseline JSON in {baseline_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"Baseline file {baseline_path} must contain a JSON object.")

    for sec_tool, sec_entries in raw.items():
        if not isinstance(sec_tool, str) or sec_tool not in _SUPPORTED_TOOLS:
            raise ValueError(f"Baseline file {baseline_path} contains unsupported tool section: {sec_tool!r}")
        _validate_tool_section(sec_entries, sec_tool)

    return raw


def load_baseline(baseline_path: Path, tool: str) -> Counter[DiagnosticKey]:
    """Load baseline counts for `tool` from JSON file."""
    raw = _load_baseline_document(baseline_path)
    if tool not in raw:
        raise ValueError(f"Baseline file {baseline_path} missing list section for '{tool}'.")
    return _validate_tool_section(raw[tool], tool)


def write_baseline(baseline_path: Path, tool: str, actual: Counter[DiagnosticKey]) -> None:
    """Safely and atomically update `tool` in the baseline file without corrupting existing data."""
    if os.path.lexists(baseline_path):
        existing = _load_baseline_document(baseline_path)
    else:
        existing = {}

    existing[tool] = serialize_counts(actual)
    content = json.dumps(existing, indent=2, sort_keys=True) + "\n"

    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(baseline_path.parent),
            prefix=f".{baseline_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(content)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(str(tmp_path), str(baseline_path))
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def serialize_counts(counts: Counter[DiagnosticKey]) -> List[Dict[str, Any]]:
    """Serialize Counter of diagnostic keys into deterministic sorted JSON entries."""
    entries: List[Dict[str, Any]] = []
    for (_tool, path, rule, message), count in sorted(counts.items()):
        entries.append({"path": path, "rule": rule, "message": message, "count": count})
    return entries


def compare_baselines(
    baseline: Counter[DiagnosticKey],
    actual: Counter[DiagnosticKey],
) -> Tuple[List[Tuple[DiagnosticKey, int, int]], List[Tuple[DiagnosticKey, int, int]]]:
    """Return (regressions, resolved) comparing actual counts against baseline."""
    regressions: List[Tuple[DiagnosticKey, int, int]] = []
    resolved: List[Tuple[DiagnosticKey, int, int]] = []

    for key in sorted(set(baseline.keys()) | set(actual.keys())):
        b_cnt = baseline.get(key, 0)
        a_cnt = actual.get(key, 0)
        if a_cnt > b_cnt:
            regressions.append((key, b_cnt, a_cnt))
        elif a_cnt < b_cnt:
            resolved.append((key, b_cnt, a_cnt))

    return regressions, resolved


def _parse_args(argv: Optional[Iterable[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Check or update static-analysis diagnostic baseline.")
    parser.add_argument("--tool", choices=["ruff", "pyright"], required=True)
    parser.add_argument("--baseline", type=Path, default=Path("quality/diagnostics_baseline.json"))
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--input-json", type=Path, default=None, help="Read pre-generated tool JSON instead of running tool.")
    parser.add_argument("--write-baseline", action="store_true", help="Write/update the tool section in the baseline file.")
    parser.add_argument("targets", nargs="*", default=_DEFAULT_TARGETS)
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Optional[Iterable[str]] = None) -> int:
    args = _parse_args(argv)
    repo_root = args.repo_root.resolve()

    try:
        if args.input_json is not None:
            payload = json.loads(args.input_json.read_text(encoding="utf-8"))
        else:
            payload = run_tool(args.tool, list(args.targets), repo_root)

        actual = (
            parse_ruff_diagnostics(payload, repo_root)
            if args.tool == "ruff"
            else parse_pyright_diagnostics(payload, repo_root)
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    baseline_path = args.baseline if args.baseline.is_absolute() else (repo_root / args.baseline)

    if args.write_baseline:
        try:
            write_baseline(baseline_path, args.tool, actual)
        except (OSError, ValueError) as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2
        print(f"[OK] Wrote {sum(actual.values())} {args.tool} baseline diagnostic(s) to {baseline_path}")
        return 0

    try:
        baseline = load_baseline(baseline_path, args.tool)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    regressions, resolved = compare_baselines(baseline, actual)
    total_base = sum(baseline.values())
    total_act = sum(actual.values())

    if resolved:
        print(f"[INFO] Resolved {args.tool} diagnostics ({len(resolved)} key(s)):")
        for (_t, path, rule, msg), b_cnt, a_cnt in resolved:
            print(f"  - {path} [{rule}] ({b_cnt} -> {a_cnt}): {msg}")

    if regressions:
        print(f"[FAIL] New or increased {args.tool} diagnostics detected ({len(regressions)} key(s)):", file=sys.stderr)
        for (_t, path, rule, msg), b_cnt, a_cnt in regressions:
            print(f"  + {path} [{rule}] ({b_cnt} -> {a_cnt}): {msg}", file=sys.stderr)
        return 1

    print(
        f"[PASS] {args.tool} baseline gate passed "
        f"(actual={total_act}, baseline={total_base}, regressions=0)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
