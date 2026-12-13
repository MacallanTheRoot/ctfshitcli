"""Targeted regression tests for Phase 2C security audit remediations."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from ctfshitcli import ui_renderer
from ctfshitcli.ai_assistant import AIAnalysisError, prepare_analysis_manifest, render_analysis_preview
from ctfshitcli.hint_manager import HintManager, render_hint_unlocked, render_hints_table
from ctfshitcli.script_manager import generate_script
from ctfshitcli.security import parse_http_origin, supports_dir_fd
from ctfshitcli.submission_history import render_submission_history as render_history_table
from ctfshitcli.workspace_manager import _solve_web_template
from tests.fixtures.helpers import strip_ansi

# ── SEC-04-FU1: Mixed-radix IPv4 hostname rejection ───────────────────────────


@pytest.mark.unit
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.0x1/f",
        "http://127.0x0.0.1/f",
        "http://169.254.0xa9.254/f",
        "http://169.254.0xa9fe/f",
        "http://127.01/f",
        "http://0x7f.0.0.1/f",
        "http://169.254.0251.254/f",
        "http://0177.0.0.1/f",
        "http://2130706433/f",
        "http://127..0.1/f",
    ],
)
def test_sec04_fu1_rejects_mixed_radix_and_non_canonical_ipv4(url: str) -> None:
    with pytest.raises(ValueError):
        parse_http_origin(url, allow_userinfo=False)


@pytest.mark.unit
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/f",
        "https://[::1]/f",
        "https://ctf.example.com/f",
        "https://0xdeadbeef.example.com/f",
    ],
)
def test_sec04_fu1_preserves_canonical_hosts(url: str) -> None:
    origin = parse_http_origin(url, allow_userinfo=False)
    assert origin.host


# ── PR5-RES-1/2/3: AI privacy short secrets, exclusion order, root identity ───


@pytest.mark.unit
def test_pr5_res1_short_configured_secrets_screened_safely(tmp_path: Path) -> None:
    chal = tmp_path / "chal_short"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 1, "name": "short"}), encoding="utf-8")
    (chal / "ab123_helper.py").write_text("x = 1\n", encoding="utf-8")
    (chal / "helper.py").write_text('KEY = "ab123"\n', encoding="utf-8")
    (chal / "s1.py").write_text("y = 2\n", encoding="utf-8")
    (chal / "cfg.py").write_text('TOKEN = "s1"\n', encoding="utf-8")
    (chal / "normal.py").write_text("cab1234 = 1\ni = 1\n", encoding="utf-8")

    manifest = prepare_analysis_manifest(chal, extra_secrets=("ab123", "s1"))
    assert [f.relative_path for f in manifest.included_files] == ["normal.py"]
    payload_text = manifest.prepared_payload_bytes.decode("utf-8")
    assert 'KEY = "ab123"' not in payload_text
    assert "ab123_helper.py" not in payload_text
    assert '"s1"' not in payload_text


@pytest.mark.unit
def test_pr5_res2_exclusion_redacts_combined_token_and_flag_filename(tmp_path: Path) -> None:
    chal = tmp_path / "chal_order"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 2, "name": "order"}), encoding="utf-8")
    (chal / "ctfd_a-ctfd_{canary_secret}.py").write_text("x = 1\n", encoding="utf-8")

    manifest = prepare_analysis_manifest(chal, flag_format="ctfd_{}")
    assert manifest.included_files == ()
    assert any(
        e.category == "sensitive_credential"
        and "canary_secret" not in e.relative_path
        and "ctfd_a" not in e.relative_path
        and "[REDACTED]" in e.relative_path
        for e in manifest.excluded_entries
    )


@pytest.mark.unit
def test_pr5_res3_root_identity_mismatch_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal = tmp_path / "chal_swap"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 3, "name": "swap"}), encoding="utf-8")
    (chal / "app.py").write_text("x = 1\n", encoding="utf-8")

    other = tmp_path / "other_dir"
    other.mkdir()
    other_stat = os.lstat(other)

    real_fstat = os.fstat
    real_lstat = os.lstat
    root_resolved = chal.resolve()
    orig_stat = real_lstat(root_resolved)

    from ctfshitcli import ai_assistant

    # 1. POSIX dir_fd path when both fd capabilities are supported
    if supports_dir_fd() and ai_assistant._SUPPORTS_SCANDIR_FD:
        with monkeypatch.context() as mp:
            def _fake_fstat(fd: int) -> os.stat_result:
                st = real_fstat(fd)
                if (st.st_dev, st.st_ino) == (orig_stat.st_dev, orig_stat.st_ino):
                    return other_stat
                return st

            mp.setattr(os, "fstat", _fake_fstat)
            with pytest.raises(AIAnalysisError, match="changed during validation"):
                prepare_analysis_manifest(chal)

    # 2. Non-POSIX fallback path: identity changes only after resolver returns
    with monkeypatch.context() as mp:
        mp.setattr(ai_assistant, "supports_dir_fd", lambda: False)
        orig_resolver = ai_assistant._resolve_analysis_root_with_identity
        state = {"resolved_done": False}

        def _wrapped_resolver(path: Path) -> tuple[Path, tuple[int, int]]:
            res = orig_resolver(path)
            state["resolved_done"] = True
            return res

        def _fake_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            if state["resolved_done"] and Path(path) == root_resolved:
                return other_stat
            return real_lstat(path, *args, **kwargs)

        mp.setattr(ai_assistant, "_resolve_analysis_root_with_identity", _wrapped_resolver)
        mp.setattr(os, "lstat", _fake_lstat)
        with pytest.raises(AIAnalysisError, match="changed during validation"):
            prepare_analysis_manifest(chal)


@pytest.mark.unit
def test_pr6_4898168410_overlapping_configured_secret_and_flag_redaction(tmp_path: Path) -> None:
    chal = tmp_path / "chal_overlap"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 4, "name": "overlap"}), encoding="utf-8")
    (chal / "CTF{inner}remaining_private_suffix.py").write_text("x = 1\n", encoding="utf-8")
    (chal / "CTF{inner_tail}.py").write_text("y = 2\n", encoding="utf-8")

    manifest = prepare_analysis_manifest(
        chal,
        extra_secrets=("CTF{inner}remaining_private_suffix", "CTF{inner"),
        flag_format="CTF{}",
    )
    assert manifest.included_files == ()
    assert manifest.prepared_payload_bytes == b""
    excluded_paths = [
        e.relative_path for e in manifest.excluded_entries if e.category == "sensitive_credential"
    ]
    assert len(excluded_paths) == 2
    for rel in excluded_paths:
        assert "remaining_private_suffix" not in rel
        assert "_tail" not in rel
        assert "inner" not in rel
        assert "[REDACTED]" in rel

    from ctfshitcli import ai_assistant

    with ai_assistant.console.capture() as cap:
        render_analysis_preview(manifest, dry_run=True)
    preview = strip_ansi(cap.get())
    assert "Dry-Run Preview (No External Request)" in preview
    assert "sensitive_credential=2" in preview
    assert "remaining_private_suffix" not in preview
    assert "_tail" not in preview
    assert "inner" not in preview


@pytest.mark.unit
def test_pr6_4898168420_tree_panel_labels_not_double_interpreted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evil_dir = tmp_path / "[link=evil]"
    evil_chal = evil_dir / "[bold red]INJECT"
    evil_chal.mkdir(parents=True)

    term_console = Console(force_terminal=True, color_system="truecolor", width=120)
    with monkeypatch.context() as mp:
        mp.setattr(ui_renderer, "console", term_console)
        with term_console.capture() as cap_init:
            ui_renderer.render_workspace_init(evil_dir, "Event", "https://ctf.example.invalid")
        with term_console.capture() as cap_chal:
            ui_renderer.render_challenge_added(evil_chal, {"meta": evil_chal / ".challenge.json"})

    init_raw = cap_init.get()
    init_plain = strip_ansi(init_raw)
    assert ";evil" not in init_raw
    assert "evil\x1b\\" not in init_raw
    assert "[link=evil]/" in init_plain

    chal_raw = cap_chal.get()
    chal_plain = strip_ansi(chal_raw)
    assert "\x1b]8;" not in chal_raw
    panel_part = chal_plain.split("  cd ", 1)[0]
    assert "[link=evil]/" in panel_part
    assert "[bold red]INJECT/" in panel_part


# ── SEC-08: Rich markup escaping & control-char stripping ─────────────────────


@pytest.mark.unit
def test_sec08_rich_renderers_escape_markup_and_strip_control_chars() -> None:
    payload_name = "[bold red]INJECT[/bold red]\x1b[31m\x07"
    payload_cat = "[red]CAT[/red]\x07"
    payload_msg = "[italic]MSG[/italic]\x1b[31m\x07"

    with ui_renderer.console.capture() as cap:
        ui_renderer.render_challenges_table(
            [{"id": 1, "name": payload_name, "category": payload_cat, "value": 100, "solved_by_me": False}]
        )
        ui_renderer.render_flag_result(1, payload_name, False, payload_msg, False, status="[red]err[/red]")
        ui_renderer.render_error("[red]ERR[/red]\x07", "[blue]DET[/blue]\x1b[31m")
        ui_renderer.render_scoreboard_table([{"name": payload_name, "score": 10, "solves": []}])
        render_hints_table([{"id": 9, "cost": 5, "content": "[red]HINT[/red]\x07"}], payload_name)
        render_hint_unlocked({"id": 9, "cost": 5, "content": "[red]HINT[/red]\x07"})
        render_history_table(
            [{"result": "incorrect", "flag": payload_name, "source": "submit", "submitted_at": "2026-01-01T00:00:00", "message": payload_msg}],
            1,
            challenge_name=payload_name,
        )

    out = cap.get()
    plain = strip_ansi(out)
    assert "\x07" not in out
    assert "[bold red]INJECT[/bold red]" in plain
    assert "[red]CAT[/red]" in plain
    assert "[italic]MSG[/italic]" in plain
    assert "[red]ERR[/red]" in plain
    assert "[blue]DET[/blue]" in plain
    assert "[red]HINT[/red]" in plain


@pytest.mark.unit
@pytest.mark.asyncio
async def test_sec08_hint_manager_instance_calls_escape_output(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeAPI:
        async def get_challenge(self, cid: int) -> dict[str, Any]:
            return {"name": "[red]Chal[/red]\x07"}

        async def get_hints(self, cid: int) -> list[dict[str, Any]]:
            return [{"id": 1, "cost": 10, "content": "[red]SecretHint[/red]\x07"}]

    hm = HintManager(_FakeAPI())  # type: ignore[arg-type]
    with ui_renderer.console.capture() as cap:
        await hm.list_hints(1)
    plain = strip_ansi(cap.get())
    assert "[red]Chal[/red]" in plain
    assert "[red]SecretHint[/red]" in plain
    assert "\x07" not in cap.get()


# ── SEC-10: Script overwrite protection & safe template patterns ──────────────


@pytest.mark.unit
def test_sec10_generate_script_refuses_overwrite_without_force_and_symlinks(tmp_path: Path) -> None:
    target = tmp_path / "base_converter.py"
    target.write_text("# user code\n", encoding="utf-8")

    with pytest.raises(FileExistsError, match="Refusing to overwrite"):
        generate_script("base_converter", tmp_path)
    assert target.read_text(encoding="utf-8") == "# user code\n"

    overwritten = generate_script("base_converter", tmp_path, force=True)
    assert overwritten == target
    assert "Multi-Base Converter" in target.read_text(encoding="utf-8")

    if os.name == "posix":
        link_path = tmp_path / "rsa_basic.py"
        outside = tmp_path / "outside.py"
        outside.write_text("# outside\n", encoding="utf-8")
        link_path.symlink_to(outside)
        with pytest.raises(ValueError, match="symlink"):
            generate_script("rsa_basic", tmp_path, force=True)
        assert outside.read_text(encoding="utf-8") == "# outside\n"


@pytest.mark.unit
def test_sec10_templates_avoid_raw_extractall_and_verify_false(tmp_path: Path) -> None:
    nested = generate_script("nested_extractor", tmp_path)
    nested_src = nested.read_text(encoding="utf-8")
    ast.parse(nested_src, filename=str(nested))
    assert ".extractall(" not in nested_src
    assert ".extract(" not in nested_src

    web_src = _solve_web_template("Web", "demo")
    ast.parse(web_src, filename="solve.py")
    assert "session.verify = True" in web_src
    assert "\n    session.verify = False" not in web_src
