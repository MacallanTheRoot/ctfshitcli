"""Unit tests for T7.4 DayiStegoSolver read-only report-v1 interoperability."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict

import pytest

from ctfshitcli.adapters import LocalWorkspaceAdapter, LocalWorkspaceReaderPort
from ctfshitcli.services.dayi_interop import (
    DAYI_INTEROP_CONTRACT,
    DAYI_SUPPORTED_SCHEMA_VERSIONS,
    DayiInteropLimits,
    load_dayi_report_summary,
)


def _valid_report_v1() -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "full_scan": True,
        "meta": {
            "tool": "dayi-stego-solver",
            "target_file": "/tmp/evidence/secret_image.png",
            "flag_pattern": "CTF\\{[^}]+\\}",
            "flag_pattern_source": "default",
            "wordlist": "/usr/share/wordlists/rockyou.txt",
            "started_at": "2026-12-17T00:00:00+00:00",
            "finished_at": "2026-12-17T00:00:12+00:00",
            "target_integrity": {
                "status": "verified",
                "scope": "pre_scan_path_observation",
                "sha256": "a" * 64,
                "size_bytes": 4096,
            },
        },
        "all_flags_found": ["CTF{super_secret_flag_value}"],
        "flag_attribution": {"CTF{super_secret_flag_value}": ["zsteg"]},
        "artifacts_found": [
            {"kind": "embedded_text", "path": "out/note.txt"},
            {"kind": "archive", "path": "out/payload.zip"},
        ],
        "retained_workspace": "/tmp/dayi-work",
        "scan_status": "completed",
        "plugins_not_run": [{"plugin": "steghide", "reason": "not installed"}],
        "analysis_limits": [{"limit": "timeout", "value": 30}],
        "tool_results": [
            {
                "tool": "zsteg",
                "command": "zsteg -a /tmp/evidence/secret_image.png",
                "stdout": "CTF{super_secret_flag_value}",
                "stderr": "",
            },
            {
                "tool": "exiftool",
                "command": "exiftool /tmp/evidence/secret_image.png",
                "stdout": "Comment: benign",
                "stderr": "",
            },
        ],
    }


def test_dayi_interop_contract_is_strictly_read_only() -> None:
    assert DAYI_SUPPORTED_SCHEMA_VERSIONS == (1,)
    assert DAYI_INTEROP_CONTRACT["auto_launch_supported"] is False
    assert DAYI_INTEROP_CONTRACT["command_execution_supported"] is False
    assert DAYI_INTEROP_CONTRACT["exposes_raw_flags"] is False


def test_load_valid_report_v1_and_prevent_secret_leakage(tmp_path: Path) -> None:
    report_path = tmp_path / "report-v1.json"
    report_path.write_text(json.dumps(_valid_report_v1()), encoding="utf-8")

    summary = load_dayi_report_summary(report_path)

    assert summary.schema_version == 1
    assert summary.tool_name == "dayi-stego-solver"
    assert summary.target_name == "secret_image.png"
    assert summary.scan_status == "completed"
    assert summary.full_scan is True
    assert summary.flags_found_count == 1
    assert summary.artifacts_count == 2
    assert summary.artifact_kinds == ("archive", "embedded_text")
    assert summary.tool_results_count == 2
    assert summary.tools_executed == ("exiftool", "zsteg")
    assert summary.plugins_not_run_count == 1
    assert summary.analysis_limits_count == 1
    assert summary.has_retained_workspace is True
    assert summary.target_integrity_status == "verified"
    assert summary.target_sha256 == "a" * 64
    assert summary.target_size_bytes == 4096

    serialized = json.dumps(summary.to_dict())
    assert "CTF{super_secret_flag_value}" not in serialized
    assert "rockyou.txt" not in serialized
    assert "zsteg -a" not in serialized


def test_adapter_read_dayi_report_summary(tmp_path: Path) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_valid_report_v1()), encoding="utf-8")

    adapter = LocalWorkspaceAdapter()
    assert isinstance(adapter, LocalWorkspaceReaderPort)
    summary = adapter.read_dayi_report_summary(report_path)
    assert summary.flags_found_count == 1
    assert summary.target_name == "secret_image.png"


@pytest.mark.parametrize("target", [
    r"C:\Users\PrivateFixture\sample.png",
    r"\\server\share\PrivateFixture\sample.png",
    "C:/Users/PrivateFixture/sample.png",
    r"PrivateFixture\sample.png",
])
def test_dayi_keeps_only_target_basename_from_windows_reports(tmp_path: Path, target: str) -> None:
    payload = _valid_report_v1()
    payload["meta"]["target_file"] = target
    report = tmp_path / "report-v1.json"
    original = json.dumps(payload)
    report.write_text(original, encoding="utf-8")

    summary = load_dayi_report_summary(report)

    assert summary.to_dict()["target_name"] == "sample.png"
    assert "PrivateFixture" not in json.dumps(summary.to_dict())
    assert report.read_text(encoding="utf-8") == original


def test_dayi_keeps_posix_basename_with_double_slash(tmp_path: Path) -> None:
    payload = _valid_report_v1()
    payload["meta"]["target_file"] = "//fixture_directory/sample.png"
    report = tmp_path / "report-v1.json"
    report.write_text(json.dumps(payload), encoding="utf-8")

    assert load_dayi_report_summary(report).target_name == "sample.png"


@pytest.mark.parametrize(("path", "name"), [
    (r"/tmp/a\b.png", r"a\b.png"),
    ("/tmp/a\udcff.png", r"a\xff.png"),
])
def test_dayi_selects_posix_basename_before_display_escaping(tmp_path: Path, path: str, name: str) -> None:
    payload = _valid_report_v1()
    payload["meta"]["target_file"] = path
    report = tmp_path / "report-v1.json"
    report.write_text(json.dumps(payload), encoding="utf-8")

    assert load_dayi_report_summary(report).target_name == name


def test_dayi_can_omit_every_label_without_changing_counts(tmp_path: Path) -> None:
    report = tmp_path / "report-v1.json"
    report.write_text(json.dumps(_valid_report_v1()), encoding="utf-8")

    summary = load_dayi_report_summary(report, limits=DayiInteropLimits(max_unique_labels=0))

    assert summary.artifact_kinds == summary.tools_executed == ()
    assert summary.artifacts_count == summary.tool_results_count == 2


def test_dayi_omits_known_flags_and_private_paths_from_summary_metadata(tmp_path: Path) -> None:
    payload = _valid_report_v1()
    found = "CTF{tested_found_value}"
    attributed = "CTF{tested_attribution_value}"
    payload["all_flags_found"] = [found]
    payload["flag_attribution"] = {attributed: ["fixture tool"]}
    payload["meta"].update({
        "tool": f"Tool with {found}", "target_file": f"/tmp/{found}.png",
        "started_at": found, "finished_at": attributed,
        "target_integrity": {"status": attributed, "sha256": "not-a-digest", "size_bytes": 4},
    })
    payload["artifacts_found"] = [{"kind": f"label-{found}"}, {"kind": "clean_artifact"}]
    payload["tool_results"] = [{"tool": f"tool-{attributed}"}, {"tool": "clean_tool"}]
    private_dir = tmp_path / "private-directory-marker"
    private_dir.mkdir()
    report = private_dir / f"{found}.json"
    report.write_text(json.dumps(payload), encoding="utf-8")

    summary = load_dayi_report_summary(report)
    data = summary.to_dict()
    serialized = json.dumps(data)

    assert found not in serialized and attributed not in serialized
    assert "private-directory-marker" not in serialized
    assert summary.source_path == ""
    assert summary.target_sha256 is None
    assert summary.artifact_kinds == ("clean_artifact",)
    assert summary.tools_executed == ("clean_tool",)


def test_dayi_uses_known_nested_flags_and_never_restores_a_suppressed_value(tmp_path: Path) -> None:
    payload = _valid_report_v1()
    payload["all_flags_found"] = []
    payload["flag_attribution"] = {}
    payload["meta"]["tool"] = "dayi-stego-solver"
    payload["meta"]["target_file"] = "/tmp/unknown"
    payload["tool_results"] = [{
        "tool": "folder-result-marker",
        "flags_found": ["dayi-stego-solver", "unknown"],
        "extracted_flags": {"fixture": ["folder-result-marker"]},
        "ocr_findings": [{"flag_decoder_chains": [{"flag": "report-v1.json"}]}],
    }]
    report = tmp_path / "report-v1.json"
    report.write_text(json.dumps(payload), encoding="utf-8")

    summary = load_dayi_report_summary(report)

    assert summary.tool_name == summary.target_name == summary.source_path == ""
    assert summary.tools_executed == ()


@pytest.mark.parametrize("bad_version", [2, 0, "1", True, None])
def test_rejects_unsupported_or_invalid_schema_version(tmp_path: Path, bad_version: Any) -> None:
    payload = _valid_report_v1()
    payload["schema_version"] = bad_version
    report_path = tmp_path / "bad-version.json"
    report_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="schema_version"):
        load_dayi_report_summary(report_path)


def test_rejects_missing_required_keys_and_bad_status(tmp_path: Path) -> None:
    payload = _valid_report_v1()
    del payload["tool_results"]
    missing_path = tmp_path / "missing.json"
    missing_path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="missing required keys"):
        load_dayi_report_summary(missing_path)

    bad_status_payload = _valid_report_v1()
    bad_status_payload["scan_status"] = "hacked"
    status_path = tmp_path / "bad-status.json"
    status_path.write_text(json.dumps(bad_status_payload), encoding="utf-8")
    with pytest.raises(ValueError, match="scan_status"):
        load_dayi_report_summary(status_path)


def test_rejects_symlink_hardlink_and_resource_limits(tmp_path: Path) -> None:
    real_path = tmp_path / "real.json"
    real_path.write_text(json.dumps(_valid_report_v1()), encoding="utf-8")

    symlink_path = tmp_path / "link.json"
    symlink_path.symlink_to(real_path)
    with pytest.raises(ValueError, match="symlink"):
        load_dayi_report_summary(symlink_path)

    hardlink_path = tmp_path / "hardlink.json"
    os.link(real_path, hardlink_path)
    with pytest.raises(ValueError, match="hardlink"):
        load_dayi_report_summary(hardlink_path)

    with pytest.raises(FileNotFoundError):
        load_dayi_report_summary(tmp_path / "does-not-exist.json")

    solo_path = tmp_path / "solo.json"
    solo_path.write_text(json.dumps(_valid_report_v1()), encoding="utf-8")
    with pytest.raises(ValueError, match="size limit"):
        load_dayi_report_summary(solo_path, limits=DayiInteropLimits(max_bytes=64))
    with pytest.raises(ValueError, match="item limit"):
        load_dayi_report_summary(solo_path, limits=DayiInteropLimits(max_items_per_list=1))


def test_sanitizes_control_characters_in_report_fields(tmp_path: Path) -> None:
    payload = _valid_report_v1()
    payload["meta"]["tool"] = "dayi\x1b[31m-solver\x07"
    payload["meta"]["target_file"] = "/tmp/\x1b[2Jevil\x00.png"
    report_path = tmp_path / "ctrl.json"
    report_path.write_text(json.dumps(payload), encoding="utf-8")

    summary = load_dayi_report_summary(report_path)
    assert "\x1b" not in summary.tool_name
    assert "\x07" not in summary.tool_name
    assert "\x1b" not in summary.target_name
    assert "\x00" not in summary.target_name


def test_dayi_rejects_malformed_root_meta_and_field_types(tmp_path: Path) -> None:
    # Non-dict root
    p1 = tmp_path / "arr.json"
    p1.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        load_dayi_report_summary(p1)

    # Missing meta keys
    p2 = tmp_path / "bad_meta.json"
    d2 = _valid_report_v1()
    del d2["meta"]["finished_at"]
    p2.write_text(json.dumps(d2), encoding="utf-8")
    with pytest.raises(ValueError, match="meta"):
        load_dayi_report_summary(p2)

    # Invalid full_scan type
    p3 = tmp_path / "bad_scan.json"
    d3 = _valid_report_v1()
    d3["full_scan"] = "yes"
    p3.write_text(json.dumps(d3), encoding="utf-8")
    with pytest.raises(ValueError, match="full_scan"):
        load_dayi_report_summary(p3)

    # Invalid plugins_not_run / retained_workspace / flag_attribution types
    for field, bad_val in [
        ("plugins_not_run", "not-a-list"),
        ("retained_workspace", 123),
        ("flag_attribution", []),
        ("tool_results", "not-a-list"),
    ]:
        p4 = tmp_path / f"bad_{field}.json"
        d4 = _valid_report_v1()
        d4[field] = bad_val
        p4.write_text(json.dumps(d4), encoding="utf-8")
        with pytest.raises(ValueError):
            load_dayi_report_summary(p4)


def test_dayi_sanitizes_surrogate_characters_for_utf8_json(tmp_path: Path) -> None:
    report_path = tmp_path / "report-surrogate.json"
    # Embed surrogate escapes in JSON (\ud800) which json.loads decodes to lone surrogates.
    payload = _valid_report_v1()
    raw_json = json.dumps(payload).replace("dayi-stego-solver", r"dayi-\ud800-solver")
    report_path.write_text(raw_json, encoding="utf-8")

    summary = load_dayi_report_summary(report_path)
    assert "\ud800" not in summary.tool_name
    encoded = json.dumps(summary.to_dict(), ensure_ascii=False).encode("utf-8")
    assert b"dayi-" in encoded


def test_dayi_rejects_hardlinks_via_single_fd_read(tmp_path: Path) -> None:
    import os

    import ctfshitcli.services.dayi_interop as dayi_mod

    assert not hasattr(dayi_mod, "_validate_report_file_path")
    src = tmp_path / "orig.json"
    src.write_text(json.dumps(_valid_report_v1()), encoding="utf-8")
    hard = tmp_path / "hard.json"
    os.link(src, hard)
    with pytest.raises(ValueError, match="hardlink"):
        load_dayi_report_summary(hard)

