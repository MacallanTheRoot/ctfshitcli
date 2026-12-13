"""CLI regression tests for T2.5 workspace path containment (REG-SEC-05)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.workspace_manager import CHALLENGE_META_FILENAME, WORKSPACE_CONFIG_FILENAME


@pytest.mark.cli
@pytest.mark.parametrize(
    "unsafe_path",
    [
        "web/../../escaped_dir",
        "/etc/passwd",
        "web\\..\\evil",
        "web//sqli",
    ],
)
def test_cli_add_rejects_unsafe_paths_and_preserves_sentinels(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
    unsafe_path: str,
) -> None:
    sentinel = temp_workspace.parent / "escaped_dir"
    assert not sentinel.exists()
    monkeypatch.chdir(temp_workspace)

    res = cli_runner.invoke(cli, ["add", unsafe_path])
    assert res.exit_code == 1
    assert not sentinel.exists()


@pytest.mark.cli
def test_cli_add_rejects_symlinked_category_without_touching_outside(
    cli_runner: CliRunner,
    temp_workspace: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside = tmp_path / "outside_target"
    outside.mkdir()
    sentinel = outside / "sentinel.txt"
    sentinel.write_text("UNTOUCHED", encoding="utf-8")

    try:
        (temp_workspace / "web").symlink_to(outside)
    except OSError:
        pytest.skip("Symlink creation not permitted in this environment")

    monkeypatch.chdir(temp_workspace)
    res = cli_runner.invoke(cli, ["add", "web/sqli"])
    assert res.exit_code == 1
    assert not (outside / "sqli").exists()
    assert sentinel.read_text(encoding="utf-8") == "UNTOUCHED"


@pytest.mark.cli
def test_cli_add_accepts_valid_nested_spaced_and_unicode_paths(
    cli_runner: CliRunner,
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)
    res = cli_runner.invoke(cli, ["add", "kripto/şifre çözüm", "--id", "9", "--points", "150"])
    assert res.exit_code == 0
    meta_path = temp_workspace / "kripto" / "şifre-çözüm" / CHALLENGE_META_FILENAME
    assert meta_path.is_file()
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["id"] == 9


@pytest.mark.cli
def test_cli_init_accepts_explicit_absolute_workspace_path(
    cli_runner: CliRunner,
    tmp_path: Path,
) -> None:
    abs_ws = (tmp_path / "abs-ws").resolve()
    res = cli_runner.invoke(
        cli,
        ["init", "https://ctf.example.invalid", "-t", "ctfd_synthetic", "--path", str(abs_ws)],
    )
    assert res.exit_code == 0
    assert (abs_ws / WORKSPACE_CONFIG_FILENAME).is_file()
