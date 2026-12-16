"""CLI & subprocess integration tests for Phase 6C interaction, terminal UI, and localization."""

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


def _subproc_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([REPO_SRC, existing]) if existing else REPO_SRC
    env["LC_ALL"] = "C.UTF-8"
    if extra:
        env.update(extra)
    return env


def _setup_ws(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    init_workspace(ws, "https://ctf.example.com", "ctfd_CANARY_6C_TOK_1122", "Phase6CCTF")
    origin = canonical_event_origin("https://ctf.example.com")
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [
                {"id": 1, "name": "Alpha SQLi", "category": "web", "value": 100, "solved_by_me": True},
                {"id": 2, "name": "Beta RSA", "category": "crypto", "value": 200, "solved_by_me": False},
            ],
            solved_team_ids={1},
            event_origin=origin,
            event_name="Phase6CCTF",
        )


@pytest.mark.cli
def test_subprocess_lang_tr_human_and_json_invariance(tmp_path: Path) -> None:
    """`--lang tr` and `CTF_LANG=tr` localize human output while keeping JSON schema 1.0 invariant."""
    ws = tmp_path / "ws_l10n"
    _setup_ws(ws)

    # 1. Human Turkish output via --lang tr
    p_doc_tr = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "--lang", "tr", "doctor"],
        cwd=str(ws),
        env=_subproc_env({"NO_COLOR": "1"}),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert p_doc_tr.returncode == 0, p_doc_tr.stderr
    assert "\x1b" not in p_doc_tr.stdout
    assert "Yerel Tanılama" in p_doc_tr.stdout
    assert "app_version" in p_doc_tr.stdout  # stable check ID never translated

    # 2. CTF_LANG=tr env precedence + --lang en override
    p_stat_env_tr = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "status"],
        cwd=str(ws),
        env=_subproc_env({"CTF_LANG": "tr", "NO_COLOR": "1"}),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert p_stat_env_tr.returncode == 0, p_stat_env_tr.stderr
    assert "Çalışma Alanı Durumu" in p_stat_env_tr.stdout

    p_stat_override_en = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "--lang", "en", "status"],
        cwd=str(ws),
        env=_subproc_env({"CTF_LANG": "tr", "NO_COLOR": "1"}),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert p_stat_override_en.returncode == 0, p_stat_override_en.stderr
    assert "Workspace Status" in p_stat_override_en.stdout

    # 3. JSON output is 100% invariant under --lang tr vs --lang en
    for args in (["doctor", "--json"], ["status", "--json"], ["list", "--offline", "--json"]):
        p_en = subprocess.run(
            [sys.executable, "-m", "ctfshitcli", "--lang", "en", *args],
            cwd=str(ws),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        p_tr = subprocess.run(
            [sys.executable, "-m", "ctfshitcli", "--lang", "tr", *args],
            cwd=str(ws),
            env=_subproc_env({"CTF_LANG": "tr"}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        assert p_en.returncode == p_tr.returncode == 0
        assert json.loads(p_en.stdout) == json.loads(p_tr.stdout)
        assert "\x1b" not in p_tr.stdout
        assert not (ws / "ctf_client.log").exists()


@pytest.mark.cli
def test_subprocess_interactive_option_validation_non_tty_and_import_isolation(tmp_path: Path) -> None:
    """Non-TTY `--interactive` exits 1 without hanging; invalid flags exit 2; browser is lazily imported."""
    ws = tmp_path / "ws_inter"
    _setup_ws(ws)

    # Non-TTY subprocess exits 1 immediately (stdin is /dev/null / pipe)
    p_nontty = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "list", "--offline", "--interactive"],
        cwd=str(ws),
        env=_subproc_env({"NO_COLOR": "1"}),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert p_nontty.returncode == 1
    assert "Interactive Terminal Required" in p_nontty.stdout
    assert not (ws / "ctf_client.log").exists()

    # Non-TTY exits 1 even when filter matches nothing
    p_nontty_empty = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "list", "--offline", "--search", "nomatch", "--interactive"],
        cwd=str(ws),
        env=_subproc_env({"NO_COLOR": "1"}),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert p_nontty_empty.returncode == 1
    assert "Interactive Terminal Required" in p_nontty_empty.stdout

    # Eager --help respects --lang tr and CTF_LANG=tr for the banner
    p_help_tr = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "--lang", "tr", "--help"],
        cwd=str(ws),
        env=_subproc_env({"NO_COLOR": "1"}),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert p_help_tr.returncode == 0
    assert "geliştirici: macallantheroot" in p_help_tr.stdout

    # Startup import isolation: services.browser is NOT imported at CLI startup
    probe = (
        "import ctfshitcli.cli, sys; "
        "sys.exit('browser imported eagerly') if 'ctfshitcli.services.browser' in sys.modules else None"
    )
    p_iso = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(tmp_path),
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert p_iso.returncode == 0, p_iso.stderr


@pytest.mark.cli
def test_cli_phase6c_option_errors_profiles_tr_and_completion(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validate --interactive/--lang option rules, Turkish profile UI, and shell completion."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    ws = tmp_path / "ws_prof"
    _setup_ws(ws)
    monkeypatch.chdir(ws)

    assert cli_runner.invoke(cli, ["list", "--interactive"]).exit_code == 2
    assert cli_runner.invoke(cli, ["list", "--offline", "--interactive", "--json"]).exit_code == 2
    assert cli_runner.invoke(cli, ["--lang", "fr", "doctor"]).exit_code == 2

    res_add = cli_runner.invoke(cli, ["--lang", "tr", "profile", "add", "demo", "--use"])
    assert res_add.exit_code == 0
    assert "Profil Eklendi" in strip_ansi(res_add.output)

    res_list = cli_runner.invoke(cli, ["--lang", "tr", "profile", "list"])
    assert res_list.exit_code == 0
    assert "Yerel Çalışma Alanı Profilleri" in strip_ansi(res_list.output)

    # CliRunner.invoke eager --help uses actual invocation args and last --lang
    res_help_tr = cli_runner.invoke(cli, ["--lang", "en", "--lang", "tr", "--help"])
    assert res_help_tr.exit_code == 0
    assert "geliştirici: macallantheroot" in strip_ansi(res_help_tr.output)

    # Static shell completion exposes --lang and --interactive
    p_comp = subprocess.run(
        [sys.executable, "-m", "ctfshitcli"],
        cwd=str(tmp_path),
        env=_subproc_env(
            {"_CTF_COMPLETE": "bash_complete", "COMP_WORDS": "ctf list --", "COMP_CWORD": "2"}
        ),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert p_comp.returncode == 0
    assert "--interactive" in p_comp.stdout

    p_root_opt = subprocess.run(
        [sys.executable, "-m", "ctfshitcli"],
        cwd=str(tmp_path),
        env=_subproc_env(
            {"_CTF_COMPLETE": "bash_complete", "COMP_WORDS": "ctf --", "COMP_CWORD": "1"}
        ),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert p_root_opt.returncode == 0
    assert "--lang" in p_root_opt.stdout
