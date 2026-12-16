"""CLI & subprocess regression tests for Phase 7 Checkpoint Zero findings."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin, get_cache_path
from ctfshitcli.workspace_manager import init_workspace
from tests.fixtures.helpers import strip_ansi

REPO_SRC = str(Path(__file__).resolve().parents[2] / "src")


def _subproc_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([REPO_SRC, existing]) if existing else REPO_SRC
    env["LC_ALL"] = "C.UTF-8"
    env["NO_COLOR"] = "1"
    if extra:
        env.update(extra)
    return env


@pytest.mark.cli
def test_4950236337_help_lang_distinguishes_option_values_and_subcommand_boundary(
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`--env --lang` consumes `--lang` as `--env` value; subcommand boundary stops root scan."""
    monkeypatch.setenv("CTF_LANG", "en")

    # 1. `--env --lang --lang tr --help` -> Turkish (first `--lang` is `--env`'s path value)
    res_tr = cli_runner.invoke(cli, ["--env", "--lang", "--lang", "tr", "--help"])
    assert res_tr.exit_code == 0
    assert "geliştirici: macallantheroot" in strip_ansi(res_tr.output)

    # 2. `-e --lang --lang tr --help` -> Turkish
    res_short = cli_runner.invoke(cli, ["-e", "--lang", "--lang", "tr", "--help"])
    assert res_short.exit_code == 0
    assert "geliştirici: macallantheroot" in strip_ansi(res_short.output)

    # 3. `--env=--lang --lang tr --help` -> Turkish
    res_eq = cli_runner.invoke(cli, ["--env=--lang", "--lang", "tr", "--help"])
    assert res_eq.exit_code == 0
    assert "geliştirici: macallantheroot" in strip_ansi(res_eq.output)

    # 4. `--log-level --lang --lang tr --help` -> Turkish (pre-parse still sees second `--lang tr`)
    res_ll = cli_runner.invoke(cli, ["--log-level", "--lang", "--lang", "tr", "--help"])
    assert res_ll.exit_code == 0
    assert "geliştirici: macallantheroot" in strip_ansi(res_ll.output)

    # 5. `--env --lang --help` with CTF_LANG=tr -> Turkish (does not misread `--help` as lang)
    monkeypatch.setenv("CTF_LANG", "tr")
    res_env_tr = cli_runner.invoke(cli, ["--env", "--lang", "--help"])
    assert res_env_tr.exit_code == 0
    assert "geliştirici: macallantheroot" in strip_ansi(res_env_tr.output)

    # 6. Subprocess verification of `--env --lang --lang tr --help` with CTF_LANG=en
    proc = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "--env", "--lang", "--lang", "tr", "--help"],
        env=_subproc_env({"CTF_LANG": "en"}),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert "geliştirici: macallantheroot" in proc.stdout

    # 7. Subcommand boundary: `_resolve_help_language` stops at subcommand token
    import click

    from ctfshitcli.cli import _resolve_help_language

    monkeypatch.setenv("CTF_LANG", "en")
    root_ctx = click.Context(cli, obj={"_raw_root_args": ("list", "--lang", "tr", "--help")})
    assert _resolve_help_language(root_ctx) == "en"

    root_ctx_before_sub = click.Context(cli, obj={"_raw_root_args": ("--lang", "tr", "list", "--help")})
    assert _resolve_help_language(root_ctx_before_sub) == "tr"


@pytest.mark.cli
def test_subprocess_sqlite_readonly_0o555_commands_preserve_db_and_sidecars(tmp_path: Path) -> None:
    """`doctor --json`, `status --json`, and `list --offline --json` succeed in a 0o555 WAL workspace."""
    if os.name != "posix":
        pytest.skip("POSIX 0o555 permissions test")

    ws = tmp_path / "ws_sub_ro"
    ws.mkdir()
    url = "https://ctf.example.com"
    origin = canonical_event_origin(url)
    init_workspace(ws, url, "ctfd_CANARY_SUB_RO", "SubROCTF")
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "Alpha", "category": "web", "value": 100, "solved_by_me": True}],
            event_origin=origin,
            event_name="SubROCTF",
        )

    db_path = get_cache_path(ws)
    db_sha_before = hashlib.sha256(db_path.read_bytes()).hexdigest()

    os.chmod(db_path, 0o444)
    os.chmod(ws, 0o555)
    try:
        for args in (["doctor", "--json"], ["status", "--json"], ["list", "--offline", "--json"]):
            proc = subprocess.run(
                [sys.executable, "-m", "ctfshitcli", *args],
                cwd=str(ws),
                env=_subproc_env(),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
            )
            assert proc.returncode == 0, f"{args} failed: {proc.stderr}"
            payload = json.loads(proc.stdout)
            assert payload["schema_version"] == "1.0"
        assert not (ws / "ctf_client.log").exists()
        for suffix in ("-wal", "-shm", "-journal"):
            assert not Path(f"{db_path}{suffix}").exists()
        assert hashlib.sha256(db_path.read_bytes()).hexdigest() == db_sha_before
    finally:
        os.chmod(ws, 0o755)
        os.chmod(db_path, 0o644)
