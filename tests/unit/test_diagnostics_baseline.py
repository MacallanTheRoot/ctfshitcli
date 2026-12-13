"""Unit tests for scripts/check_diagnostics_baseline.py."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from scripts.check_diagnostics_baseline import load_baseline, run_tool
from scripts.check_diagnostics_baseline import main as baseline_main


def _write_json(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.unit
def test_ruff_baseline_exact_match_and_line_shift_pass(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    _write_json(
        baseline,
        {
            "ruff": [
                {
                    "path": "src/example.py",
                    "rule": "F401",
                    "message": "`os` imported but unused",
                    "count": 1,
                }
            ]
        },
    )

    # Same diagnostic at a different line and with an absolute path -> normalized and passes
    abs_file = str((tmp_path / "src" / "example.py").resolve())
    tool_out = _write_json(
        tmp_path / "ruff_out.json",
        [
            {
                "filename": abs_file,
                "code": "F401",
                "message": "`os` imported but unused",
                "location": {"row": 99, "column": 1},
            }
        ],
    )
    rc = baseline_main(["--tool", "ruff", "--baseline", str(baseline), "--repo-root", str(tmp_path), "--input-json", str(tool_out)])
    assert rc == 0


@pytest.mark.unit
def test_ruff_baseline_fails_on_new_duplicate_and_equal_swap(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    _write_json(
        baseline,
        {
            "ruff": [
                {
                    "path": "src/a.py",
                    "rule": "F401",
                    "message": "`os` imported but unused",
                    "count": 1,
                }
            ]
        },
    )

    # 1) Duplicate count increase (1 -> 2) fails
    dup_out = _write_json(
        tmp_path / "dup.json",
        [
            {"filename": "src/a.py", "code": "F401", "message": "`os` imported but unused"},
            {"filename": "src/a.py", "code": "F401", "message": "`os` imported but unused"},
        ],
    )
    assert baseline_main(["--tool", "ruff", "--baseline", str(baseline), "--repo-root", str(tmp_path), "--input-json", str(dup_out)]) == 1

    # 2) Equal aggregate count swap (old resolved, 1 new added) MUST still fail
    swap_out = _write_json(
        tmp_path / "swap.json",
        [
            {"filename": "src/b.py", "code": "F841", "message": "Local variable `x` is assigned to but never used"},
        ],
    )
    assert baseline_main(["--tool", "ruff", "--baseline", str(baseline), "--repo-root", str(tmp_path), "--input-json", str(swap_out)]) == 1


@pytest.mark.unit
def test_pyright_baseline_resolved_and_regression(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    _write_json(
        baseline,
        {
            "pyright": [
                {
                    "path": "main.py",
                    "rule": "reportArgumentType",
                    "message": "Bad arg",
                    "count": 1,
                }
            ]
        },
    )

    # Resolved -> exit 0
    resolved_out = _write_json(tmp_path / "py_ok.json", {"generalDiagnostics": []})
    assert baseline_main(["--tool", "pyright", "--baseline", str(baseline), "--repo-root", str(tmp_path), "--input-json", str(resolved_out)]) == 0

    # Regression -> exit 1
    reg_out = _write_json(
        tmp_path / "py_bad.json",
        {
            "generalDiagnostics": [
                {"file": str(tmp_path / "main.py"), "severity": "error", "rule": "reportArgumentType", "message": "Bad arg"},
                {"file": str(tmp_path / "src/new.py"), "severity": "error", "rule": "reportReturnType", "message": "Missing return"},
            ]
        },
    )
    assert baseline_main(["--tool", "pyright", "--baseline", str(baseline), "--repo-root", str(tmp_path), "--input-json", str(reg_out)]) == 1


@pytest.mark.unit
def test_missing_or_malformed_baseline_and_tool_json_exit_two(tmp_path: Path) -> None:
    tool_ok = _write_json(tmp_path / "ruff_ok.json", [])

    # Missing baseline -> exit 2
    assert baseline_main(["--tool", "ruff", "--baseline", str(tmp_path / "missing.json"), "--repo-root", str(tmp_path), "--input-json", str(tool_ok)]) == 2

    # Corrupt baseline JSON -> exit 2
    bad_base = tmp_path / "bad_base.json"
    bad_base.write_text("{not valid", encoding="utf-8")
    assert baseline_main(["--tool", "ruff", "--baseline", str(bad_base), "--repo-root", str(tmp_path), "--input-json", str(tool_ok)]) == 2

    # Malformed tool output -> exit 2
    good_base = _write_json(tmp_path / "good_base.json", {"ruff": []})
    bad_tool = _write_json(tmp_path / "bad_tool.json", {"unexpected": "dict"})
    assert baseline_main(["--tool", "ruff", "--baseline", str(good_base), "--repo-root", str(tmp_path), "--input-json", str(bad_tool)]) == 2


@pytest.mark.unit
@pytest.mark.parametrize(
    "bad_count",
    [True, False, 0, -1, -5, 1.5, "1", None, [], {}],
)
def test_baseline_loader_rejects_invalid_counts(tmp_path: Path, bad_count: Any) -> None:
    baseline = tmp_path / "baseline.json"
    _write_json(
        baseline,
        {
            "ruff": [
                {
                    "path": "src/example.py",
                    "rule": "F401",
                    "message": "`os` imported but unused",
                    "count": bad_count,
                }
            ]
        },
    )
    with pytest.raises(ValueError):
        load_baseline(baseline, "ruff")

    tool_ok = _write_json(tmp_path / "ruff_ok.json", [])
    rc = baseline_main(
        ["--tool", "ruff", "--baseline", str(baseline), "--repo-root", str(tmp_path), "--input-json", str(tool_ok)]
    )
    assert rc == 2


@pytest.mark.unit
@pytest.mark.parametrize("valid_count", [1, 2, 46])
def test_baseline_loader_accepts_positive_integer_counts(tmp_path: Path, valid_count: int) -> None:
    baseline = tmp_path / "baseline.json"
    _write_json(
        baseline,
        {
            "ruff": [
                {
                    "path": "src/example.py",
                    "rule": "F401",
                    "message": "`os` imported but unused",
                    "count": valid_count,
                }
            ]
        },
    )
    counts = load_baseline(baseline, "ruff")
    assert counts[("ruff", "src/example.py", "F401", "`os` imported but unused")] == valid_count


@pytest.mark.unit
def test_write_baseline_creates_missing_and_preserves_other_tool(tmp_path: Path) -> None:
    baseline = tmp_path / "nested" / "baseline.json"
    pyright_out = _write_json(
        tmp_path / "pyright_out.json",
        {
            "generalDiagnostics": [
                {"file": str(tmp_path / "main.py"), "severity": "error", "rule": "reportArgumentType", "message": "Bad"}
            ]
        },
    )
    rc1 = baseline_main(
        [
            "--tool",
            "pyright",
            "--baseline",
            str(baseline),
            "--repo-root",
            str(tmp_path),
            "--input-json",
            str(pyright_out),
            "--write-baseline",
        ]
    )
    assert rc1 == 0
    assert baseline.is_file()
    first_data = json.loads(baseline.read_text(encoding="utf-8"))
    assert "pyright" in first_data
    assert "ruff" not in first_data

    ruff_out = _write_json(
        tmp_path / "ruff_out.json",
        [{"filename": "src/a.py", "code": "F401", "message": "unused"}],
    )
    rc2 = baseline_main(
        [
            "--tool",
            "ruff",
            "--baseline",
            str(baseline),
            "--repo-root",
            str(tmp_path),
            "--input-json",
            str(ruff_out),
            "--write-baseline",
        ]
    )
    assert rc2 == 0
    second_data = json.loads(baseline.read_text(encoding="utf-8"))
    assert second_data["pyright"] == first_data["pyright"]
    assert len(second_data["ruff"]) == 1


@pytest.mark.unit
@pytest.mark.parametrize(
    "corrupt_content",
    [
        "{corrupt json",
        "[]",
        json.dumps({"unknown": []}),
        json.dumps({"pyright": "bad"}),
        json.dumps({"pyright": [{"path": "a.py", "rule": "R", "message": "m", "count": True}]}),
    ],
)
def test_write_baseline_preserves_corrupted_or_invalid_schema_bytes(tmp_path: Path, corrupt_content: str) -> None:
    baseline = tmp_path / "baseline.json"
    original_bytes = corrupt_content.encode("utf-8")
    baseline.write_bytes(original_bytes)

    ruff_out = _write_json(tmp_path / "ruff_out.json", [])
    rc = baseline_main(
        [
            "--tool",
            "ruff",
            "--baseline",
            str(baseline),
            "--repo-root",
            str(tmp_path),
            "--input-json",
            str(ruff_out),
            "--write-baseline",
        ]
    )
    assert rc == 2
    assert baseline.read_bytes() == original_bytes


@pytest.mark.unit
def test_write_baseline_rejects_directory_and_unreadable_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dir_baseline = tmp_path / "baseline_dir"
    dir_baseline.mkdir()
    ruff_out = _write_json(tmp_path / "ruff_out.json", [])
    rc_dir = baseline_main(
        [
            "--tool",
            "ruff",
            "--baseline",
            str(dir_baseline),
            "--repo-root",
            str(tmp_path),
            "--input-json",
            str(ruff_out),
            "--write-baseline",
        ]
    )
    assert rc_dir == 2
    assert dir_baseline.is_dir()

    unreadable = tmp_path / "unreadable.json"
    original_bytes = b'{"pyright": []}'
    unreadable.write_bytes(original_bytes)

    real_read_text = Path.read_text

    def failing_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == unreadable:
            raise OSError("Permission denied")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", failing_read_text)
    rc_unreadable = baseline_main(
        [
            "--tool",
            "ruff",
            "--baseline",
            str(unreadable),
            "--repo-root",
            str(tmp_path),
            "--input-json",
            str(ruff_out),
            "--write-baseline",
        ]
    )
    assert rc_unreadable == 2
    assert unreadable.read_bytes() == original_bytes


@pytest.mark.unit
def test_write_baseline_atomic_replace_failure_leaves_original_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline = tmp_path / "baseline.json"
    original_bytes = json.dumps({"pyright": [{"path": "a.py", "rule": "R", "message": "m", "count": 1}]}).encode(
        "utf-8"
    )
    baseline.write_bytes(original_bytes)
    ruff_out = _write_json(tmp_path / "ruff_out.json", [])

    def failing_replace(src: Any, dst: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", failing_replace)
    rc = baseline_main(
        [
            "--tool",
            "ruff",
            "--baseline",
            str(baseline),
            "--repo-root",
            str(tmp_path),
            "--input-json",
            str(ruff_out),
            "--write-baseline",
        ]
    )
    assert rc == 2
    assert baseline.read_bytes() == original_bytes
    leftover_tmps = [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftover_tmps == []


@pytest.mark.unit
def test_ordinary_verification_preserves_baseline_and_reports_resolved(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = tmp_path / "baseline.json"
    original_bytes = json.dumps(
        {
            "ruff": [
                {"path": "src/a.py", "rule": "F401", "message": "unused", "count": 1},
            ]
        },
        indent=2,
    ).encode("utf-8")
    baseline.write_bytes(original_bytes)

    # Pass
    pass_out = _write_json(
        tmp_path / "pass.json",
        [{"filename": "src/a.py", "code": "F401", "message": "unused"}],
    )
    assert (
        baseline_main(
            ["--tool", "ruff", "--baseline", str(baseline), "--repo-root", str(tmp_path), "--input-json", str(pass_out)]
        )
        == 0
    )
    assert baseline.read_bytes() == original_bytes

    # Regression
    reg_out = _write_json(
        tmp_path / "reg.json",
        [
            {"filename": "src/a.py", "code": "F401", "message": "unused"},
            {"filename": "src/b.py", "code": "F841", "message": "unused var"},
        ],
    )
    assert (
        baseline_main(
            ["--tool", "ruff", "--baseline", str(baseline), "--repo-root", str(tmp_path), "--input-json", str(reg_out)]
        )
        == 1
    )
    assert baseline.read_bytes() == original_bytes

    # Resolved
    resolved_out = _write_json(tmp_path / "resolved.json", [])
    assert (
        baseline_main(
            [
                "--tool",
                "ruff",
                "--baseline",
                str(baseline),
                "--repo-root",
                str(tmp_path),
                "--input-json",
                str(resolved_out),
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    assert "[INFO] Resolved ruff diagnostics" in captured.out
    assert baseline.read_bytes() == original_bytes


@pytest.mark.unit
def test_run_tool_failure_modes_and_target_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "src").mkdir()
    baseline = _write_json(tmp_path / "baseline.json", {"ruff": []})

    # Empty targets
    with pytest.raises(ValueError, match="target"):
        run_tool("ruff", [], tmp_path)

    # Missing target path
    with pytest.raises(FileNotFoundError, match="nonexistent_dir"):
        run_tool("ruff", ["nonexistent_dir"], tmp_path)
    rc_missing = baseline_main(
        ["--tool", "ruff", "--baseline", str(baseline), "--repo-root", str(tmp_path), "nonexistent_dir"]
    )
    assert rc_missing == 2

    # Non-0/1 exit code
    def fake_run_rc2(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["ruff"], returncode=2, stdout="", stderr="fatal error")

    monkeypatch.setattr(subprocess, "run", fake_run_rc2)
    with pytest.raises(RuntimeError, match="unexpected code 2"):
        run_tool("ruff", ["src"], tmp_path)
    assert baseline_main(["--tool", "ruff", "--baseline", str(baseline), "--repo-root", str(tmp_path), "src"]) == 2

    # Missing executable (OSError)
    def fake_run_oserror(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("No such file or directory: 'ruff'")

    monkeypatch.setattr(subprocess, "run", fake_run_oserror)
    with pytest.raises(RuntimeError, match="Failed to execute ruff"):
        run_tool("ruff", ["src"], tmp_path)
    assert baseline_main(["--tool", "ruff", "--baseline", str(baseline), "--repo-root", str(tmp_path), "src"]) == 2

    # Invalid JSON on stdout with returncode=0
    def fake_run_bad_json(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["ruff"], returncode=0, stdout="{not json", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run_bad_json)
    with pytest.raises(RuntimeError, match="invalid JSON"):
        run_tool("ruff", ["src"], tmp_path)
    assert baseline_main(["--tool", "ruff", "--baseline", str(baseline), "--repo-root", str(tmp_path), "src"]) == 2


@pytest.mark.unit
@pytest.mark.parametrize(
    "bad_pyright_payload",
    [
        [],
        {},
        {"generalDiagnostics": "not-a-list"},
        {"generalDiagnostics": ["not-a-dict"]},
        {"generalDiagnostics": [{"file": 123, "severity": "error", "message": "m"}]},
    ],
)
def test_invalid_pyright_tool_json_returns_two(tmp_path: Path, bad_pyright_payload: Any) -> None:
    baseline = _write_json(tmp_path / "baseline.json", {"pyright": []})
    bad_tool = _write_json(tmp_path / "bad_pyright.json", bad_pyright_payload)
    rc = baseline_main(
        ["--tool", "pyright", "--baseline", str(baseline), "--repo-root", str(tmp_path), "--input-json", str(bad_tool)]
    )
    assert rc == 2


@pytest.mark.unit
def test_committed_baseline_uses_migrated_namespace_paths_and_preserves_counts() -> None:
    """Committed diagnostics baseline must use migrated `src/ctfshitcli/` paths and preserve 46/15 totals."""
    repo_root = Path(__file__).resolve().parents[2]
    baseline_path = repo_root / "quality" / "diagnostics_baseline.json"

    ruff_counts = load_baseline(baseline_path, "ruff")
    pyright_counts = load_baseline(baseline_path, "pyright")

    assert sum(ruff_counts.values()) == 46
    assert sum(pyright_counts.values()) == 15

    all_paths = {path for (_tool, path, _rule, _msg) in (*ruff_counts.keys(), *pyright_counts.keys())}
    assert "main.py" not in all_paths
    assert "csl_ctf_entry.py" not in all_paths
    for p in all_paths:
        assert p.startswith("src/ctfshitcli/") or p == "src/csl_ctf_entry.py", f"Unmigrated baseline path: {p}"
    assert "src/ctfshitcli/cli.py" in all_paths
    assert "src/csl_ctf_entry.py" in all_paths
