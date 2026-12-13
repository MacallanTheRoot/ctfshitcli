"""Unit regression tests for T2.5 workspace path containment and symlink safety (REG-SEC-05)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ctfshitcli.workspace_manager import (
    CHALLENGE_META_FILENAME,
    WORKSPACE_CONFIG_FILENAME,
    add_challenge,
    detect_challenge_context,
    find_workspace_root,
    init_workspace,
    update_challenge_meta,
)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("challenge_path", "expected_parts"),
    [
        ("web/easy-sqli", ("web", "easy-sqli")),
        ("web/easy/sqli", ("web", "easy", "sqli")),
        ("web/Login Bypass", ("web", "login-bypass")),
        ("reverse engineering/crack me", ("reverse engineering", "crack-me")),
        ("kripto/şifre çözüm 1", ("kripto", "şifre-çözüm-1")),
        ("misc/v1.2_(beta)+1", ("misc", "v1.2_(beta)+1")),
    ],
)
def test_add_challenge_preserves_valid_nested_spaced_unicode_and_punctuation_paths(
    temp_workspace: Path,
    challenge_path: str,
    expected_parts: tuple[str, ...],
) -> None:
    created = add_challenge(
        challenge_path=challenge_path,
        challenge_id=101,
        points=200,
        description="Synthetic valid challenge",
        workspace_root=temp_workspace,
    )
    expected_dir = temp_workspace.resolve().joinpath(*expected_parts)
    assert created["root"].resolve() == expected_dir
    assert (expected_dir / "challenge.txt").is_file()
    assert (expected_dir / CHALLENGE_META_FILENAME).is_file()

    # Repeated invocation remains functional inside existing workspace
    created_again = add_challenge(
        challenge_path=challenge_path,
        challenge_id=101,
        points=200,
        workspace_root=temp_workspace,
    )
    assert created_again["root"].resolve() == expected_dir


@pytest.mark.unit
def test_explicit_absolute_workspace_root_and_nested_discovery(tmp_path: Path) -> None:
    abs_ws = (tmp_path / "explicit_abs_ws").resolve()
    abs_ws.mkdir()
    init_workspace(abs_ws, "https://ctf.example.invalid", "ctfd_synthetic_abs", "Abs Event")

    created = add_challenge("pwn/stack-bof", challenge_id=7, points=300, workspace_root=abs_ws)
    assert created["root"].resolve() == abs_ws / "pwn" / "stack-bof"
    assert find_workspace_root(created["root"]) == abs_ws


@pytest.mark.unit
@pytest.mark.parametrize(
    "unsafe_path",
    [
        "web/../../escaped_dir",
        "../outside",
        "web/../escape",
        "web/easy/../../escape",
        "web/..",
        "web/.. ",
        "/etc/passwd",
        "/web/sqli",
        "/tmp/evil/chal",
        "C:/windows/system32",
        "C:\\evil\\chal",
        "web\\..\\escaped",
        "web\\sqli",
        "web//sqli",
        "web/sqli/",
        "web/./sqli",
        "./web/sqli",
        "web/sqli\x00.txt",
        "web/sqli\nevil",
        "",
        "   ",
        "web/   ",
    ],
)
def test_add_challenge_rejects_traversal_absolute_and_ambiguous_paths_without_side_effects(
    tmp_path: Path,
    unsafe_path: str,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.invalid", "ctfd_synthetic_path")

    sibling_evil = tmp_path / "ws_evil"
    sibling_evil.mkdir()
    sentinel = sibling_evil / "sentinel.txt"
    sentinel.write_text("PROTECTED_SENTINEL", encoding="utf-8")

    outside_escaped = tmp_path / "escaped_dir"
    assert not outside_escaped.exists()

    with pytest.raises(ValueError):
        add_challenge(unsafe_path, challenge_id=1, points=100, workspace_root=ws)

    assert sentinel.read_text(encoding="utf-8") == "PROTECTED_SENTINEL"
    assert not outside_escaped.exists()


@pytest.mark.unit
def test_add_challenge_does_not_create_partial_dirs_before_rejection(temp_workspace: Path) -> None:
    with pytest.raises(ValueError):
        add_challenge("newcat/../../escape", workspace_root=temp_workspace)
    assert not (temp_workspace / "newcat").exists()

    with pytest.raises(ValueError):
        add_challenge("newcat/sub/..", workspace_root=temp_workspace)
    assert not (temp_workspace / "newcat").exists()


@pytest.mark.unit
def test_add_challenge_rejects_symlink_ancestors_and_destinations(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.invalid", "ctfd_synthetic_sym")

    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    outside_sentinel = outside_dir / "sentinel.txt"
    outside_sentinel.write_text("KEEP_ME", encoding="utf-8")

    # 1. Symlinked category ancestor pointing outside workspace
    try:
        (ws / "web").symlink_to(outside_dir)
    except OSError:
        pytest.skip("Symlink creation not permitted in this environment")

    with pytest.raises(ValueError):
        add_challenge("web/sqli", challenge_id=1, points=100, workspace_root=ws)
    assert not (outside_dir / "sqli").exists()
    assert outside_sentinel.read_text(encoding="utf-8") == "KEEP_ME"

    # 2. Symlinked final challenge directory pointing outside workspace
    (ws / "crypto").mkdir()
    (ws / "crypto" / "rsa").symlink_to(outside_dir)
    with pytest.raises(ValueError):
        add_challenge("crypto/rsa", challenge_id=2, points=100, workspace_root=ws)
    assert not (outside_dir / "challenge.txt").exists()
    assert not (outside_dir / CHALLENGE_META_FILENAME).exists()

    # 3. Symlinked metadata/challenge files inside valid challenge dir
    chal_dir = ws / "crypto" / "aes"
    chal_dir.mkdir()
    (chal_dir / CHALLENGE_META_FILENAME).symlink_to(outside_sentinel)
    with pytest.raises(ValueError):
        add_challenge("crypto/aes", challenge_id=3, points=100, workspace_root=ws)
    assert outside_sentinel.read_text(encoding="utf-8") == "KEEP_ME"

    # 4. Dangling symlink at category
    (ws / "dangling").symlink_to(tmp_path / "nonexistent_target")
    with pytest.raises(ValueError):
        add_challenge("dangling/chal", challenge_id=4, points=100, workspace_root=ws)
    assert not (tmp_path / "nonexistent_target").exists()


@pytest.mark.unit
def test_add_challenge_rejects_file_vs_dir_conflicts_and_special_objects(temp_workspace: Path) -> None:
    # Regular file at category path
    cat_file = temp_workspace / "web"
    cat_file.write_text("NOT_A_DIR", encoding="utf-8")
    with pytest.raises(ValueError):
        add_challenge("web/sqli", workspace_root=temp_workspace)
    assert cat_file.read_text(encoding="utf-8") == "NOT_A_DIR"

    # Regular file at challenge dir path
    (temp_workspace / "pwn").mkdir()
    chal_file = temp_workspace / "pwn" / "bof"
    chal_file.write_text("NOT_A_CHAL_DIR", encoding="utf-8")
    with pytest.raises(ValueError):
        add_challenge("pwn/bof", workspace_root=temp_workspace)
    assert chal_file.read_text(encoding="utf-8") == "NOT_A_CHAL_DIR"

    # Directory at .challenge.json
    chal_dir = temp_workspace / "pwn" / "heap"
    chal_dir.mkdir()
    (chal_dir / CHALLENGE_META_FILENAME).mkdir()
    with pytest.raises(ValueError):
        add_challenge("pwn/heap", workspace_root=temp_workspace)
    assert (chal_dir / CHALLENGE_META_FILENAME).is_dir()

    # POSIX FIFO special file at challenge or metadata path
    if hasattr(os, "mkfifo"):
        fifo_dir = temp_workspace / "pwn" / "fifo_chal"
        fifo_dir.mkdir()
        os.mkfifo(fifo_dir / CHALLENGE_META_FILENAME)
        with pytest.raises(ValueError):
            add_challenge("pwn/fifo_chal", workspace_root=temp_workspace)


@pytest.mark.unit
def test_init_workspace_and_meta_helpers_reject_unsafe_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("SAFE", encoding="utf-8")

    ws = tmp_path / "ws_init_sym"
    ws.mkdir()
    try:
        (ws / "flags.csv").symlink_to(outside)
    except OSError:
        pytest.skip("Symlink creation not permitted in this environment")

    with pytest.raises(ValueError):
        init_workspace(ws, "https://ctf.example.invalid", "ctfd_synthetic")
    assert outside.read_text(encoding="utf-8") == "SAFE"

    # update_challenge_meta & detect_challenge_context reject symlinked .challenge.json
    ws_ok = tmp_path / "ws_ok"
    ws_ok.mkdir()
    init_workspace(ws_ok, "https://ctf.example.invalid", "ctfd_synthetic")
    chal_dir = ws_ok / "misc" / "sym"
    chal_dir.mkdir(parents=True)
    (chal_dir / CHALLENGE_META_FILENAME).symlink_to(outside)

    assert detect_challenge_context(chal_dir) is None
    with pytest.raises(ValueError):
        update_challenge_meta(chal_dir, solved=True, flag="flag{x}")
    assert outside.read_text(encoding="utf-8") == "SAFE"
    assert (ws_ok / WORKSPACE_CONFIG_FILENAME).is_file()
