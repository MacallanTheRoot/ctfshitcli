"""CLI integration tests for Phase 7B commands (`stats`, `report`, `export/import workspace`)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.workspace_manager import CHALLENGE_META_FILENAME, WORKSPACE_CONFIG_FILENAME


def _make_workspace(root: Path) -> Path:
    ws = root / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text(
        json.dumps({"event_name": "Phase7B CTF", "ctf_url": "https://ctf.example.org"}),
        encoding="utf-8",
    )
    (ws / ".env").write_text("CTF_TOKEN=do_not_leak_token\n", encoding="utf-8")
    cdir = ws / "Web" / "xss"
    cdir.mkdir(parents=True)
    (cdir / CHALLENGE_META_FILENAME).write_text(
        json.dumps({"id": 1, "name": "XSS", "category": "Web", "solved": True, "flag": "CTF{hidden_flag}"}),
        encoding="utf-8",
    )
    (cdir / "README.md").write_text("# XSS\nNotes\n", encoding="utf-8")
    with OfflineCache(ws) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "XSS", "category": "Web", "value": 150, "solved_by_me": True}],
            solved_team_ids={1},
            event_origin=canonical_event_origin("https://ctf.example.org"),
            event_name="Phase7B CTF",
        )
    return ws


def test_cli_stats_and_report_en_tr_and_readonly_0o555(tmp_path: Path, monkeypatch) -> None:
    ws = _make_workspace(tmp_path)
    monkeypatch.chdir(ws)
    os.chmod(ws, 0o555)
    runner = CliRunner()
    try:
        res_json = runner.invoke(cli, ["stats", "--json"])
        assert res_json.exit_code == 0
        payload = json.loads(res_json.output)
        assert payload["command"] == "stats"
        assert payload["data"]["summary"]["total_challenges"] == 1
        assert "CTF{hidden_flag}" not in res_json.output
        assert not (ws / "ctf_client.log").exists()

        res_tr = runner.invoke(cli, ["--lang", "tr", "report", "--format", "markdown"])
        assert res_tr.exit_code == 0
        assert "Yerel Çalışma Alanı Raporu" in res_tr.output

        res_csv = runner.invoke(cli, ["report", "--format", "csv"])
        assert res_csv.exit_code == 0
        assert "category,total,completed" in res_csv.output
    finally:
        os.chmod(ws, 0o755)


def test_cli_export_and_import_workspace_round_trip(tmp_path: Path, monkeypatch) -> None:
    ws = _make_workspace(tmp_path)
    bundle = tmp_path / "ws_bundle.tar.gz"
    dest = tmp_path / "restored_ws"
    monkeypatch.chdir(ws)
    runner = CliRunner()

    dry_exp = runner.invoke(cli, ["export", "workspace", "--output", str(bundle), "--dry-run", "--json"])
    assert dry_exp.exit_code == 0
    assert not bundle.exists()
    assert not (ws / "ctf_client.log").exists()

    exp = runner.invoke(cli, ["export", "workspace", "--output", str(bundle), "--json"])
    assert exp.exit_code == 0
    assert bundle.exists()
    assert "CTF{hidden_flag}" not in exp.output

    imp = runner.invoke(cli, ["import", "workspace", "--input", str(bundle), "--dest", str(dest), "--json"])
    assert imp.exit_code == 0
    imp_data = json.loads(imp.output)
    assert imp_data["command"] == "import workspace"
    assert imp_data["data"]["files_written"] == 3
    assert (dest / "Web" / "xss" / "README.md").exists()
