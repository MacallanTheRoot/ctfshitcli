"""Phase 4 final backward compatibility and historical workspace fixture tests."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

import csl_ctf_entry
import main as root_main
from ctfshitcli import (
    api_client,
    cli_context,
    config_manager,
    exceptions,
    file_downloader,
    flag_submitter,
    models,
    offline_cache,
    submission_history,
    workspace_manager,
)
from ctfshitcli.cli import cli
from ctfshitcli.cli import main as cli_main
from ctfshitcli.submission_history import load_attempts_result
from tests.fixtures.helpers import strip_ansi

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.cli
def test_phase4_entrypoints_commands_and_banner_compatibility(
    cli_runner: CliRunner,
    tmp_path: Path,
) -> None:
    """All entrypoints, 22 top-level commands, 11 nested commands, hidden scrape, and single banner hold."""
    assert csl_ctf_entry._bootstrap() is sys.modules["ctfshitcli.cli"]
    assert csl_ctf_entry.main is cli_main
    assert root_main.main is cli_main
    assert root_main.cli is cli

    expected_top = [
        "init",
        "add",
        "list",
        "scrape",
        "pull",
        "submit",
        "bulk",
        "track",
        "config",
        "set",
        "categories",
        "hint",
        "submissions",
        "export",
        "import",
        "watch",
        "sync",
        "script",
        "ai",
        "doctor",
        "status",
        "stats",
        "report",
        "profile",
        "completion",
    ]
    assert list(cli.commands.keys()) == expected_top

    nested = {
        name: list(cmd.commands.keys())
        for name, cmd in cli.commands.items()
        if isinstance(cmd, click.Group)
    }
    assert nested == {
        "hint": ["list", "unlock"],
        "export": ["writeups", "workspace"],
        "import": ["workspace"],
        "script": ["list", "generate"],
        "ai": ["analyze"],
        "profile": ["list", "show", "add", "use", "remove"],
    }
    assert cli.commands["scrape"].hidden is True

    root_res = cli_runner.invoke(cli, [])
    assert root_res.exit_code == 0
    assert strip_ansi(root_res.output).count("CSC - CtfShitCli") == 1

    proc_main = subprocess.run(
        [sys.executable, str(REPO_ROOT / "main.py"), "--help"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_main.returncode == 0
    assert "Usage:" in proc_main.stdout


@pytest.mark.unit
def test_phase4_model_exception_catch_and_identity_contracts() -> None:
    """Relocated exceptions and models preserve identity, catch compatibility, and repr safety."""
    pairs = [
        (api_client.APIError, exceptions.APIError),
        (api_client.AuthenticationError, exceptions.AuthenticationError),
        (api_client.NotFoundError, exceptions.NotFoundError),
        (api_client.RateLimitError, exceptions.RateLimitError),
        (api_client.ServerError, exceptions.ServerError),
        (api_client.ResponseValidationError, exceptions.ResponseValidationError),
        (api_client.ResponseSizeError, exceptions.ResponseSizeError),
        (api_client.AmbiguousRequestError, exceptions.AmbiguousRequestError),
        (file_downloader.DownloadSecurityError, exceptions.DownloadSecurityError),
        (file_downloader.DownloadResourceLimitError, exceptions.DownloadResourceLimitError),
        (config_manager.WorkspaceConfigError, exceptions.WorkspaceConfigError),
        (offline_cache.OfflineCacheError, exceptions.OfflineCacheError),
        (offline_cache.CacheValidationError, exceptions.CacheValidationError),
        (offline_cache.CacheIdentityMismatchError, exceptions.CacheIdentityMismatchError),
        (offline_cache.CacheResourceLimitError, exceptions.CacheResourceLimitError),
        (offline_cache.CacheLockedError, exceptions.CacheLockedError),
        (offline_cache.CacheCorruptError, exceptions.CacheCorruptError),
        (flag_submitter.FlagSubmissionResult, models.FlagSubmissionResult),
        (submission_history.HistoryLoadResult, models.HistoryLoadResult),
        (cli_context.slugify, workspace_manager.slugify),
    ]
    for legacy_obj, canonical_obj in pairs:
        assert legacy_obj is canonical_obj

    with pytest.raises(api_client.APIError):
        raise exceptions.RateLimitError("rate limited", retry_after=5.0)
    with pytest.raises(file_downloader.DownloadSecurityError):
        raise exceptions.DownloadResourceLimitError("too big")
    with pytest.raises(ValueError):
        raise config_manager.WorkspaceConfigError("bad cfg")


@pytest.mark.cli
def test_historical_workspace_formats_preserved_and_malformed_fail_safely(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Historical workspace files remain readable without forced migration; malformed inputs fail safely."""
    ws = tmp_path / "legacy_ws"
    ws.mkdir()

    # Historical .ctf_config.json (v2.0 with extra user field)
    cfg_path = ws / ".ctf_config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "ctf_name": "LegacyEvent",
                "ctf_url": "https://legacy.ctf.invalid",
                "ctf_token": "ctfd_legacy_token_1234",
                "version": "2.0",
                "custom_note": "keep-me",
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Historical flags.csv and user-authored notes
    flags_path = ws / "flags.csv"
    legacy_flags_bytes = b"challenge_id,flag,category,name\n1,flag{old},web,legacy-web\n"
    flags_path.write_bytes(legacy_flags_bytes)
    notes_dir = ws / "notes"
    notes_dir.mkdir()
    user_note = notes_dir / "recon.md"
    user_note.write_text("user-authored recon notes\n", encoding="utf-8")

    # Historical challenge dir with solved state, flag, custom fields, and user files
    chal_dir = ws / "web" / "legacy-web"
    chal_dir.mkdir(parents=True)
    (chal_dir / "README.md").write_text("# User README\n", encoding="utf-8")
    (chal_dir / "solve.py").write_text("# user solve script\n", encoding="utf-8")
    (chal_dir / "challenge.txt").write_text("legacy description\n", encoding="utf-8")
    meta_path = chal_dir / ".challenge.json"
    meta_path.write_text(
        json.dumps(
            {
                "id": 1,
                "name": "legacy-web",
                "category": "web",
                "points": 100,
                "solved": True,
                "flag": "flag{old}",
                "created_at": "2025-01-01T00:00:00",
                "custom_meta": "preserve-me",
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Historical attempts.json
    attempts_path = chal_dir / "attempts.json"
    legacy_attempts_bytes = json.dumps(
        [{"challenge_id": 1, "flag": "flag{old}", "result": "correct", "message": "Accepted"}]
    ).encode("utf-8")
    attempts_path.write_bytes(legacy_attempts_bytes)

    # Legacy SQLite ctf_cache.db without cache_meta table
    db_path = ws / "ctf_cache.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE challenges (
                id             INTEGER PRIMARY KEY,
                name           TEXT    NOT NULL,
                category       TEXT    NOT NULL DEFAULT '',
                value          INTEGER NOT NULL DEFAULT 0,
                description    TEXT,
                files_json     TEXT    NOT NULL DEFAULT '[]',
                solved_by_me   INTEGER NOT NULL DEFAULT 0,
                solved_by_team INTEGER NOT NULL DEFAULT 0,
                synced_at      TEXT    NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO challenges (id, name, category, value, solved_by_me, synced_at) "
            "VALUES (1, 'legacy-web', 'web', 100, 1, '2025-01-01T00:00:00')"
        )
        conn.commit()
    finally:
        conn.close()
    db_bytes_before = db_path.read_bytes()

    monkeypatch.chdir(ws)

    # 1. Offline list reads legacy DB without cache_meta and does not mutate DB bytes
    res_list = cli_runner.invoke(cli, ["list", "--offline"])
    assert res_list.exit_code == 0
    out_list = strip_ansi(res_list.output)
    assert "legacy-web" in out_list
    assert "legacy cache" in out_list
    assert db_path.read_bytes() == db_bytes_before

    # 2. Config update preserves unknown fields and v2.0 structure
    workspace_manager.update_workspace_config("timeout", "30", workspace_root=ws)
    updated_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert updated_cfg["custom_note"] == "keep-me"
    assert updated_cfg["version"] == "2.0"
    assert updated_cfg["api_timeout"] == 30

    # 3. Re-scaffolding preserves solved state, flag, custom fields, and user files
    workspace_manager.add_challenge("web/legacy-web", challenge_id=1, points=150, workspace_root=ws)
    merged_meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert merged_meta["solved"] is True
    assert merged_meta["flag"] == "flag{old}"
    assert merged_meta["custom_meta"] == "preserve-me"
    assert (chal_dir / "README.md").read_text(encoding="utf-8") == "# User README\n"
    assert (chal_dir / "solve.py").read_text(encoding="utf-8") == "# user solve script\n"
    assert (chal_dir / "challenge.txt").read_text(encoding="utf-8") == "legacy description\n"
    assert user_note.read_text(encoding="utf-8") == "user-authored recon notes\n"
    assert flags_path.read_bytes() == legacy_flags_bytes

    # 4. Legacy attempts.json remains readable without rewriting
    hist = load_attempts_result(chal_dir)
    assert hist.status == "ok"
    assert len(hist.attempts) == 1
    assert attempts_path.read_bytes() == legacy_attempts_bytes

    # 5. Malformed inputs fail safely and preserve original bytes
    bad_dir = tmp_path / "bad_ws"
    bad_dir.mkdir()
    bad_cfg = bad_dir / ".ctf_config.json"
    bad_cfg_bytes = b"{not-valid-json"
    bad_cfg.write_bytes(bad_cfg_bytes)
    with pytest.raises(ValueError):
        workspace_manager.load_workspace_config(bad_dir)
    assert bad_cfg.read_bytes() == bad_cfg_bytes

    bad_attempts = bad_dir / "attempts.json"
    bad_attempts_bytes = b"{corrupt-attempts"
    bad_attempts.write_bytes(bad_attempts_bytes)
    bad_hist = load_attempts_result(bad_dir)
    assert bad_hist.status != "ok"
    assert bad_hist.attempts == []
    assert bad_attempts.read_bytes() == bad_attempts_bytes
