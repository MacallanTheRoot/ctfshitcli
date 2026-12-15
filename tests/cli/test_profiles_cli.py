"""CLI tests for `ctf profile` and `--profile` read-only selection (T6.6)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.workspace_manager import init_workspace
from tests.fixtures.helpers import strip_ansi

REPO_SRC = str(Path(__file__).resolve().parents[2] / "src")


def _make_ws(ws: Path, *, url: str, name: str, chal_name: str) -> str:
    tok = f"ctfd_CANARY_{name}_TOKEN_99"
    ws.mkdir(parents=True, exist_ok=True)
    init_workspace(ws, url, tok, name)
    origin = canonical_event_origin(url)
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": chal_name, "category": "web", "value": 100, "solved_by_me": False}],
            event_origin=origin,
            event_name=name,
        )
    return tok


@pytest.mark.cli
def test_cli_profile_crud_and_explicit_readonly_selection(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`ctf profile` manages local profiles and `status`/`list --offline` accept `--profile`."""
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))

    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    tok_a = _make_ws(ws_a, url="https://a.ctf.example", name="AlphaCTF", chal_name="alpha-sqli")
    tok_b = _make_ws(ws_b, url="https://b.ctf.example", name="BetaCTF", chal_name="beta-xss")

    other_cwd = tmp_path / "elsewhere"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)

    res_add_a = cli_runner.invoke(
        cli,
        ["profile", "add", "alpha", "--workspace", str(ws_a), "--description", "Alpha event", "--use"],
    )
    assert res_add_a.exit_code == 0, res_add_a.output

    res_add_b = cli_runner.invoke(
        cli,
        ["profile", "add", "beta", "--workspace", str(ws_b)],
    )
    assert res_add_b.exit_code == 0, res_add_b.output

    # No ctf_client.log created in other_cwd by profile commands
    assert not (other_cwd / "ctf_client.log").exists()

    res_list = cli_runner.invoke(cli, ["profile", "list"])
    assert res_list.exit_code == 0
    out_list = strip_ansi(res_list.output)
    assert "alpha" in out_list
    assert "beta" in out_list

    res_show = cli_runner.invoke(cli, ["profile", "show", "beta"])
    assert res_show.exit_code == 0
    assert "BetaCTF" in strip_ansi(res_show.output)

    # `ctf status --profile beta --json` inspects ws_b even when cwd is elsewhere
    res_status = cli_runner.invoke(cli, ["status", "--profile", "beta", "--json"])
    assert res_status.exit_code == 0, res_status.output
    st_doc = json.loads(res_status.output)
    assert st_doc["data"]["config"]["event_name"] == "BetaCTF"
    assert st_doc["data"]["cache"]["total"] == 1

    # `ctf list --offline --profile alpha --json` lists ws_a
    res_offline = cli_runner.invoke(cli, ["list", "--offline", "--profile", "alpha", "--json"])
    assert res_offline.exit_code == 0, res_offline.output
    list_doc = json.loads(res_offline.output)
    assert list_doc["data"]["challenges"][0]["name"] == "alpha-sqli"

    # `--env` precedence preserved with `--profile` (mismatch triggers identity_mismatch)
    other_env = tmp_path / "other.env"
    other_env.write_text("CTF_URL=https://other.ctf.example\n", encoding="utf-8")
    res_env_mis = cli_runner.invoke(
        cli,
        ["--env", str(other_env), "list", "--offline", "--profile", "alpha", "--json"],
    )
    assert res_env_mis.exit_code == 1
    assert json.loads(res_env_mis.output)["data"]["cache"]["status"] == "identity_mismatch"

    # `--profile` rejected on online `list`
    res_online = cli_runner.invoke(cli, ["list", "--profile", "alpha"])
    assert res_online.exit_code == 2

    # Missing `--profile` in JSON mode emits valid JSON error
    res_missing_prof = cli_runner.invoke(cli, ["status", "--profile", "nope", "--json"])
    assert res_missing_prof.exit_code == 1
    assert json.loads(res_missing_prof.output)["status"] == "error"

    # Switch active profile and remove without deleting workspace
    assert cli_runner.invoke(cli, ["profile", "use", "beta"]).exit_code == 0
    assert cli_runner.invoke(cli, ["profile", "remove", "beta"]).exit_code == 0
    assert (ws_b / ".ctf_config.json").exists()

    reg_text = (xdg / "ctfshitcli" / "profiles.json").read_text(encoding="utf-8")
    assert tok_a not in reg_text
    assert tok_b not in reg_text


@pytest.mark.cli
def test_subprocess_profile_readonly_cwd(tmp_path: Path) -> None:
    """Subprocess `ctf profile list` works in a 0o555 directory without creating ctf_client.log."""
    xdg = tmp_path / "xdg"
    ro_dir = tmp_path / "ro"
    ro_dir.mkdir()
    os.chmod(ro_dir, 0o555)
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([REPO_SRC, existing]) if existing else REPO_SRC
    env["XDG_CONFIG_HOME"] = str(xdg)
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "ctfshitcli", "profile", "list"],
            cwd=str(ro_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, proc.stderr
        assert not (ro_dir / "ctf_client.log").exists()
    finally:
        os.chmod(ro_dir, 0o755)


@pytest.mark.cli
def test_profile_list_offline_uses_profile_default_env_not_caller_env(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4932457370: --profile B resolves default .env relative to B when B's .ctf_config.json omits ctf_url."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))

    caller_dir = tmp_path / "caller_a"
    caller_dir.mkdir()
    (caller_dir / ".env").write_text("CTF_URL=https://a.ctf.example\n", encoding="utf-8")

    ws_b = tmp_path / "ws_b"
    ws_b.mkdir()
    (ws_b / ".ctf_config.json").write_text(json.dumps({"ctf_name": "BetaNoUrl"}), encoding="utf-8")
    (ws_b / ".env").write_text("CTF_URL=https://b.ctf.example\n", encoding="utf-8")
    origin_b = canonical_event_origin("https://b.ctf.example")
    with OfflineCache(ws_b, expected_origin=origin_b) as cache:
        cache.replace_snapshot(
            [{"id": 2, "name": "beta-only", "category": "web", "value": 100, "solved_by_me": False}],
            event_origin=origin_b,
            event_name="BetaNoUrl",
        )

    assert cli_runner.invoke(cli, ["profile", "add", "beta", "--workspace", str(ws_b)]).exit_code == 0

    monkeypatch.chdir(caller_dir)
    res = cli_runner.invoke(cli, ["list", "--offline", "--profile", "beta", "--json"])
    assert res.exit_code == 0, res.output
    doc = json.loads(res.output)
    assert doc["data"]["challenges"][0]["name"] == "beta-only"


@pytest.mark.cli
def test_profile_add_use_no_bracket_double_escape_and_default_flat(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brackets in workspace path are not double-escaped, and --flat preference applies to offline list."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))

    ws_flat = tmp_path / "ws[2026]"
    _make_ws(ws_flat, url="https://flat.ctf.example", name="FlatCTF", chal_name="flat-chal")

    res_add = cli_runner.invoke(
        cli,
        ["profile", "add", "flatprof", "--workspace", str(ws_flat), "--flat"],
    )
    assert res_add.exit_code == 0, res_add.output
    out_add = strip_ansi(res_add.output)
    assert "ws[2026]" in out_add
    assert "ws\\[2026]" not in out_add

    res_use = cli_runner.invoke(cli, ["profile", "use", "flatprof"])
    assert res_use.exit_code == 0, res_use.output
    out_use = strip_ansi(res_use.output)
    assert "ws[2026]" in out_use
    assert "ws\\[2026]" not in out_use

    # Flat profile renders flat table (with Category column) even without --flat flag
    res_list_flat = cli_runner.invoke(cli, ["list", "--offline", "--profile", "flatprof"])
    assert res_list_flat.exit_code == 0, res_list_flat.output
    out_flat = strip_ansi(res_list_flat.output)
    assert "Category" in out_flat
    assert "flat-chal" in out_flat

    # Non-flat profile retains grouped rendering (no Category column header)
    ws_grp = tmp_path / "ws_grouped"
    _make_ws(ws_grp, url="https://grp.ctf.example", name="GrpCTF", chal_name="grp-chal")
    assert cli_runner.invoke(cli, ["profile", "add", "grpprof", "--workspace", str(ws_grp)]).exit_code == 0
    res_list_grp = cli_runner.invoke(cli, ["list", "--offline", "--profile", "grpprof"])
    assert res_list_grp.exit_code == 0, res_list_grp.output
    out_grp = strip_ansi(res_list_grp.output)
    assert "Category" not in out_grp
    assert "grp-chal" in out_grp
