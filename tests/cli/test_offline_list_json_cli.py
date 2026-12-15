"""Tests for structured JSON output of `ctf list --offline --json` (T6.3)."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.models import OfflineChallengeListResult
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin, get_cache_path
from ctfshitcli.output_json import (
    MAX_JSON_OUTPUT_BYTES,
    SCHEMA_VERSION,
    render_json_document,
    serialize_offline_list_report,
)
from ctfshitcli.workspace_manager import add_challenge, init_workspace

REPO_SRC = str(Path(__file__).resolve().parents[2] / "src")


def _subproc_env() -> dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([REPO_SRC, existing]) if existing else REPO_SRC
    env["LC_ALL"] = "C.UTF-8"
    return env


def _build_secret_canary_workspace(ws: Path) -> dict[str, str]:
    secrets = {
        "token": "ctfd_CANARY_LIST_TOKEN_112233",
        "llm": "AIzaSyCanaryListKey0987654321",
        "discord": "https://discord.com/api/webhooks/123456789012345678/CanaryListWebhook",
        "flag": "flag{CANARY_LIST_FLAG_4455}",
        "attempt_flag": "flag{CANARY_LIST_ATTEMPT_6677}",
        "desc": "SENSITIVE_DESCRIPTION_CANARY_DO_NOT_EMIT",
        "file_url": "https://files.example.com/files/secret.zip?token=SIGNED_URL_CANARY_8899",
    }
    ws.mkdir(parents=True, exist_ok=True)
    init_workspace(ws, "https://ctf.example.com", secrets["token"], "ListCanaryCTF")
    cfg_path = ws / ".ctf_config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["llm_api_key"] = secrets["llm"]
    cfg["discord_webhook_url"] = secrets["discord"]
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    if os.name == "posix":
        os.chmod(cfg_path, 0o600)

    c1 = add_challenge("web/sqli-canary", challenge_id=10, points=150, workspace_root=ws)
    meta_path = c1["root"] / ".challenge.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["solved"] = True
    meta["flag"] = secrets["flag"]
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    (c1["root"] / "attempts.json").write_text(
        json.dumps([{"challenge_id": 10, "flag": secrets["attempt_flag"], "result": "incorrect"}]),
        encoding="utf-8",
    )

    origin = canonical_event_origin("https://ctf.example.com")
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [
                {
                    "id": 10,
                    "name": "sqli-canary",
                    "category": "web",
                    "value": 150,
                    "description": secrets["desc"],
                    "files": [secrets["file_url"]],
                    "solved_by_me": True,
                },
                {
                    "id": 11,
                    "name": "xss-unsolved",
                    "category": "web",
                    "value": 250,
                    "description": secrets["desc"],
                    "files": [],
                    "solved_by_me": False,
                },
            ],
            solved_team_ids={10},
            event_origin=origin,
            event_name="ListCanaryCTF",
        )
    return secrets


@pytest.mark.cli
def test_subprocess_list_offline_json_allowlist_and_privacy(tmp_path: Path) -> None:
    """Subprocess `ctf list --offline --json` emits valid UTF-8 JSON with strict allowlist & zero secrets."""
    ws = tmp_path / "ws"
    secrets = _build_secret_canary_workspace(ws)

    proc = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "list", "--offline", "--search", "sqli", "--solved", "--json"],
        cwd=str(ws),
        env=_subproc_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert "\x1b" not in proc.stdout
    assert "CSC - CtfShitCli" not in proc.stdout
    assert not (ws / "ctf_client.log").exists()

    doc = json.loads(proc.stdout)
    assert set(doc.keys()) == {"schema_version", "command", "status", "data", "warnings", "errors"}
    assert doc["schema_version"] == SCHEMA_VERSION
    assert doc["command"] == "list"
    assert doc["status"] == "ok"

    data = doc["data"]
    assert data["data_source"] == "offline_cache"
    assert data["filters"] == {"category": None, "search": "sqli", "solved": "solved"}
    assert data["counts"] == {
        "dataset_total": 2,
        "matched": 1,
        "solved": 1,
        "unsolved": 0,
        "earned_points": 150,
        "total_points": 150,
    }
    assert data["cache"]["status"] == "ok"
    assert data["cache"]["available"] is True
    assert data["cache"]["event_origin"] == "https://ctf.example.com:443"

    assert len(data["challenges"]) == 1
    item = data["challenges"][0]
    assert set(item.keys()) == {"id", "name", "category", "points", "solved", "solved_by_team", "file_count"}
    assert item["id"] == 10
    assert item["file_count"] == 1
    assert "description" not in item
    assert "files" not in item

    combined = proc.stdout + proc.stderr
    for secret_val in secrets.values():
        assert secret_val not in combined


@pytest.mark.cli
def test_list_offline_json_error_stale_and_empty_states(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`list --offline --json` emits valid JSON for missing workspace, missing cache, stale, and mismatch."""
    # 1. --json without --offline fails with exit 2
    res_online = cli_runner.invoke(cli, ["list", "--json"])
    assert res_online.exit_code == 2

    # 2. Outside workspace
    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()
    monkeypatch.chdir(empty_dir)
    res_nows = cli_runner.invoke(cli, ["list", "--offline", "--json"])
    assert res_nows.exit_code == 1
    doc_nows = json.loads(res_nows.output)
    assert doc_nows["status"] == "error"
    assert doc_nows["data"]["cache"]["available"] is False
    assert doc_nows["errors"]

    # 3. Stale cache -> status == "warning", exit 0
    ws = tmp_path / "ws_stale"
    _build_secret_canary_workspace(ws)
    monkeypatch.chdir(ws)
    old_ts = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    conn = sqlite3.connect(get_cache_path(ws))
    conn.execute("UPDATE cache_meta SET value = ? WHERE key = 'last_sync_at';", (old_ts,))
    conn.commit()
    conn.close()
    res_stale = cli_runner.invoke(cli, ["list", "--offline", "--json"])
    assert res_stale.exit_code == 0
    doc_stale = json.loads(res_stale.output)
    assert doc_stale["status"] == "warning"
    assert doc_stale["data"]["cache"]["is_stale"] is True
    assert any("stale" in w.lower() for w in doc_stale["warnings"])

    # 4. Zero-match filter -> status == "warning" (due to stale), matched == 0, dataset_total == 2, exit 0
    res_zero = cli_runner.invoke(cli, ["list", "--offline", "--search", "nomatch", "--json"])
    assert res_zero.exit_code == 0
    doc_zero = json.loads(res_zero.output)
    assert doc_zero["data"]["counts"]["dataset_total"] == 2
    assert doc_zero["data"]["counts"]["matched"] == 0

    # 5. Identity mismatch -> status == "error", exit 1
    bad_env = tmp_path / "other.env"
    bad_env.write_text("CTF_URL=https://other.example.com\n", encoding="utf-8")
    res_mis = cli_runner.invoke(cli, ["--env", str(bad_env), "list", "--offline", "--json"])
    assert res_mis.exit_code == 1
    doc_mis = json.loads(res_mis.output)
    assert doc_mis["status"] == "error"
    assert doc_mis["data"]["cache"]["status"] == "identity_mismatch"


@pytest.mark.unit
def test_render_json_document_enforces_max_size_bound() -> None:
    """render_json_document rejects payloads exceeding MAX_JSON_OUTPUT_BYTES."""
    huge = OfflineChallengeListResult(
        status="ok",
        challenges=(),
        dataset_total_count=0,
    )
    payload = serialize_offline_list_report(huge)
    payload["data"]["challenges"] = [{"id": 1, "name": "x" * MAX_JSON_OUTPUT_BYTES}]
    with pytest.raises(ValueError, match="maximum size limit"):
        render_json_document(payload)


@pytest.mark.unit
def test_serialize_offline_list_report_strips_userinfo_and_surrogates() -> None:
    """serialize_offline_list_report strips URL userinfo and handles surrogate paths safely."""
    res = OfflineChallengeListResult(
        status="error",
        error="Failed for https://user:secret_pass@ctf.example.com",
    )
    doc = serialize_offline_list_report(res, workspace_root=Path("/tmp/ws_\udcff"))
    rendered = render_json_document(doc)
    assert "secret_pass" not in rendered
    assert json.loads(rendered)["data"]["workspace_root"] == "/tmp/ws_\\xff"


@pytest.mark.cli
def test_list_offline_json_oversized_emits_error_document_and_exits_one(
    tmp_path: Path,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4932457394: Size-limit ValueError from emit_json_document returns a small JSON error doc with exit 1."""
    ws = tmp_path / "ws_big"
    _build_secret_canary_workspace(ws)
    monkeypatch.chdir(ws)
    # Full 2-challenge JSON is ~1250+ bytes; error envelope without challenges is ~850 bytes.
    monkeypatch.setattr("ctfshitcli.output_json.MAX_JSON_OUTPUT_BYTES", 1100)

    res = cli_runner.invoke(cli, ["list", "--offline", "--json"])
    assert res.exit_code == 1
    doc = json.loads(res.output)
    assert doc["status"] == "error"
    assert doc["data"]["challenges"] == []
    assert any("maximum size limit" in e for e in doc["errors"])
