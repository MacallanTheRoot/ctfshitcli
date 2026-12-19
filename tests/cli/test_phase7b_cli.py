"""CLI integration tests for Phase 7B commands (`stats`, `report`, `export/import workspace`)."""

from __future__ import annotations

import inspect
import json
import os
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.services.portability import _IMPORT_SUPPORTS_DIR_FD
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


@pytest.mark.parametrize("command", [("pull",), ("hint", "list")])
@pytest.mark.parametrize(("origin", "explicit_id", "allow"), [
    ("legacy", False, True),
    ("https://event.example.invalid:443", False, False),
    ("https://event.example.invalid:443", True, True),
    ("https://another.example.invalid", False, False),
    (None, False, False),
    (None, True, True),
])
def test_operational_challenge_inference_checks_restored_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: tuple[str, ...],
    origin: str | None, explicit_id: bool, allow: bool,
) -> None:
    from ctfshitcli import cli_context
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    challenge = tmp_path / "challenge"
    challenge.mkdir()
    metadata: dict[str, Any] = {"id": 42, "name": "Fixture"}
    if origin != "legacy":
        metadata[PORTABLE_EVENT_ORIGIN_KEY] = origin
    (challenge / CHALLENGE_META_FILENAME).write_text(json.dumps(metadata), encoding="utf-8")
    env_file = tmp_path / "event.env"
    env_file.write_text("CTF_URL=https://event.example.invalid\nCTF_TOKEN=ctfd_synthetic_fixture\n", encoding="utf-8")
    monkeypatch.chdir(challenge)

    class ClientBoundaryReached(Exception):
        pass

    def stop_before_client(config: object) -> None:
        raise ClientBoundaryReached

    monkeypatch.setattr(cli_context, "make_client", stop_before_client)
    options = ["--id", "42"] if explicit_id else []
    result = CliRunner().invoke(cli, ["--env", str(env_file), *command, *options])
    if allow:
        assert isinstance(result.exception, ClientBoundaryReached)
    else:
        assert result.exit_code == 1
        assert not isinstance(result.exception, ClientBoundaryReached)
        assert "require explicit selection" in result.output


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


@pytest.mark.parametrize("workspace_url", [
    "https://other.example.invalid", "https://EVENT.example.invalid:443/workspace", None,
])
def test_cli_stats_and_report_respect_workspace_event_with_explicit_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, workspace_url: str | None,
) -> None:
    ws = tmp_path / "workspace"
    challenge = ws / "Web" / "fixture"
    challenge.mkdir(parents=True)
    workspace_config = {"ctf_url": workspace_url} if workspace_url is not None else {"ctf_name": "Legacy fixture"}
    (ws / WORKSPACE_CONFIG_FILENAME).write_text(json.dumps(workspace_config), encoding="utf-8")
    (challenge / CHALLENGE_META_FILENAME).write_text('{"id":1,"category":"Web","solved":true}', encoding="utf-8")
    (challenge / "attempts.json").write_text('[{"result":"correct"}]', encoding="utf-8")
    env_file = tmp_path / "selected.env"
    env_file.write_text("CTF_URL=https://event.example.invalid\nCTF_TOKEN=ctfd_fixture_only\n", encoding="utf-8")
    monkeypatch.chdir(ws)
    runner = CliRunner()
    differing_event = workspace_url == "https://other.example.invalid"

    data_by_language = []
    for lang in ("en", "tr"):
        result = runner.invoke(cli, ["--lang", lang, "--env", str(env_file), "stats", "--json"])
        assert result.exit_code == int(differing_event), result.output
        payload = json.loads(result.output)
        assert payload["schema_version"] == "1.0"
        del payload["data"]["generated_at"]
        data_by_language.append(payload)
    assert data_by_language[0] == data_by_language[1]

    output_file = tmp_path / "report.json"
    output_file.write_bytes(b"Existing report")
    report = runner.invoke(
        cli, ["--lang", "tr", "--env", str(env_file), "report", "--format", "json", "-o", str(output_file)]
    )
    stats = data_by_language[0]
    if differing_event:
        assert stats["status"] == "error"
        assert stats["data"]["event_origin"] is None
        assert stats["data"]["summary"]["completed_challenges"] is None
        assert stats["data"]["activity"]["available"] is False
        assert report.exit_code == 1
        assert "farklı bir etkinliğe ait" in " ".join(report.output.split())
        assert output_file.read_bytes() == b"Existing report"
    else:
        assert stats["data"]["summary"]["completed_challenges"] == 1
        assert stats["data"]["activity"]["total_attempts"] == 1
        assert report.exit_code == 0, report.output
        assert json.loads(output_file.read_bytes())["schema_version"] == "1.0"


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

    args = ["import", "workspace", "--input", str(bundle), "--dest", str(dest), "--json"]
    if not _IMPORT_SUPPORTS_DIR_FD:
        preview = runner.invoke(cli, [*args, "--dry-run"])
        assert preview.exit_code == 0
        assert not dest.exists()
        return

    imp = runner.invoke(cli, args)
    assert imp.exit_code == 0
    imp_data = json.loads(imp.output)
    assert imp_data["command"] == "import workspace"
    assert imp_data["data"]["files_written"] == 3
    assert (dest / "Web" / "xss" / "README.md").exists()


def test_cli_stats_human_report_output_dayi_and_portability_human_flows(tmp_path: Path, monkeypatch) -> None:
    ws = _make_workspace(tmp_path)
    monkeypatch.chdir(ws)
    runner = CliRunner()

    # Human stats EN & TR (exercises render_stats_report)
    st_en = runner.invoke(cli, ["stats"])
    assert st_en.exit_code == 0
    assert "Local Workspace & Team Statistics" in st_en.output
    st_tr = runner.invoke(cli, ["--lang", "tr", "stats"])
    assert st_tr.exit_code == 0
    assert "Yerel Çalışma Alanı ve Takım İstatistikleri" in st_tr.output

    # Missing profile error exit 1
    st_err = runner.invoke(cli, ["stats", "--profile", "no-such-profile"])
    assert st_err.exit_code == 1

    # Valid & invalid --dayi-report, --output atomic write, and symlink rejection
    dayi_json = tmp_path / "dayi-v1.json"
    dayi_json.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "full_scan": True,
                "meta": {
                    "tool": "dayi-stego-solver",
                    "target_file": "img.png",
                    "flag_pattern": "CTF\\{.*\\}",
                    "flag_pattern_source": "default",
                    "wordlist": "",
                    "started_at": "2026-12-17T00:00:00+00:00",
                    "finished_at": "2026-12-17T00:00:01+00:00",
                },
                "all_flags_found": ["CTF{secret}"],
                "flag_attribution": {},
                "artifacts_found": [],
                "retained_workspace": None,
                "scan_status": "completed",
                "plugins_not_run": [],
                "analysis_limits": [],
                "tool_results": [],
            }
        ),
        encoding="utf-8",
    )
    out_html = tmp_path / "report.html"
    rep_html = runner.invoke(
        cli,
        ["report", "--format", "html", "--dayi-report", str(dayi_json), "--output", str(out_html)],
    )
    assert rep_html.exit_code == 0
    assert "<!DOCTYPE html>" in out_html.read_text(encoding="utf-8")

    sym_out = tmp_path / "sym_report.md"
    sym_out.symlink_to(out_html)
    rep_sym = runner.invoke(cli, ["report", "--output", str(sym_out)])
    assert rep_sym.exit_code == 1

    rep_bad_dayi = runner.invoke(cli, ["report", "--dayi-report", str(tmp_path / "missing.json")])
    assert rep_bad_dayi.exit_code == 1

    rep_bad_prof = runner.invoke(cli, ["report", "--profile", "no-such-profile"])
    assert rep_bad_prof.exit_code == 1

    # Human export/import workspace + dry-run file list/warnings + overwrite refusal + relative/default --dest
    bundle = tmp_path / "human.tar.gz"
    dry_human = runner.invoke(cli, ["export", "workspace", "--output", str(bundle), "--dry-run"])
    assert dry_human.exit_code == 0
    assert "workspace/Web/xss/README.md" in dry_human.output
    assert "Warning" in dry_human.output and "metadata and Markdown" in dry_human.output
    dry_human_tr = runner.invoke(cli, ["--lang", "tr", "export", "workspace", "--output", str(bundle), "--dry-run"])
    assert dry_human_tr.exit_code == 0
    assert "üstverileri ve Markdown" in dry_human_tr.output
    assert runner.invoke(cli, ["export", "workspace", "--output", str(bundle)]).exit_code == 0
    assert runner.invoke(cli, ["export", "workspace", "--output", str(bundle)]).exit_code == 1
    assert runner.invoke(cli, ["export", "workspace", "--output", str(bundle), "--overwrite"]).exit_code == 0

    dest = tmp_path / "human_dest"
    assert runner.invoke(cli, ["import", "workspace", "--input", str(bundle), "--dest", str(dest), "--dry-run"]).exit_code == 0
    if not _IMPORT_SUPPORTS_DIR_FD:
        return

    assert runner.invoke(cli, ["import", "workspace", "--input", str(bundle), "--dest", str(dest)]).exit_code == 0
    assert runner.invoke(cli, ["import", "workspace", "--input", str(bundle), "--dest", str(dest)]).exit_code == 1

    # Default --dest (omitted) and relative --dest restored
    empty_cwd = tmp_path / "empty_cwd"
    empty_cwd.mkdir()
    monkeypatch.chdir(empty_cwd)
    assert runner.invoke(cli, ["import", "workspace", "--input", str(bundle)]).exit_code == 0
    assert (empty_cwd / "Web" / "xss" / "README.md").exists()
    assert runner.invoke(cli, ["import", "workspace", "--input", str(bundle), "--dest", "restored"]).exit_code == 1
    assert not (empty_cwd / "restored").exists()
    assert runner.invoke(cli, ["import", "workspace", "--input", str(bundle), "--dest", "../restored"]).exit_code == 0
    assert (tmp_path / "restored" / "Web" / "xss" / "README.md").exists()


def test_cli_stats_report_env_validation_protected_targets_and_csv_warnings(tmp_path: Path, monkeypatch) -> None:
    ws = _make_workspace(tmp_path)
    monkeypatch.chdir(ws)
    runner_options: dict[str, Any] = {"mix_stderr": False} if "mix_stderr" in inspect.signature(CliRunner).parameters else {}
    runner = CliRunner(**runner_options)

    # M3: missing --env must fail with exit 1 on both stats and report
    missing_env = tmp_path / "missing.env"
    assert runner.invoke(cli, ["--env", str(missing_env), "stats"]).exit_code == 1
    assert runner.invoke(cli, ["--env", str(missing_env), "report"]).exit_code == 1

    named_env = ws / "settings.env"
    named_env.write_bytes(b"CTF_URL=https://ctf.example.org\nCTF_TOKEN=dummy_named_env\n")
    blocked = runner.invoke(cli, ["--env", str(named_env), "report", "-o", str(named_env)])
    assert blocked.exit_code == 1 and "selected input file" in blocked.output
    assert named_env.read_bytes() == b"CTF_URL=https://ctf.example.org\nCTF_TOKEN=dummy_named_env\n"

    # M2: refuse overwriting protected workspace files or --dayi-report inputs
    cfg_before = (ws / WORKSPACE_CONFIG_FILENAME).read_text(encoding="utf-8")
    rep_prot = runner.invoke(cli, ["report", "--output", str(ws / WORKSPACE_CONFIG_FILENAME)])
    assert rep_prot.exit_code == 1
    assert (ws / WORKSPACE_CONFIG_FILENAME).read_text(encoding="utf-8") == cfg_before

    dayi_json = tmp_path / "dayi-in.json"
    dayi_payload = {
        "schema_version": 1,
        "full_scan": True,
        "meta": {
            "tool": "dayi-stego-solver",
            "target_file": "img.png",
            "flag_pattern": "CTF\\{.*\\}",
            "flag_pattern_source": "default",
            "wordlist": "",
            "started_at": "2026-12-17T00:00:00+00:00",
            "finished_at": "2026-12-17T00:00:01+00:00",
        },
        "all_flags_found": [],
        "flag_attribution": {},
        "artifacts_found": [],
        "retained_workspace": None,
        "scan_status": "completed",
        "plugins_not_run": [],
        "analysis_limits": [],
        "tool_results": [],
    }
    dayi_json.write_text(json.dumps(dayi_payload), encoding="utf-8")
    rep_dayi_out = runner.invoke(cli, ["report", "--dayi-report", str(dayi_json), "--output", str(dayi_json)])
    assert rep_dayi_out.exit_code == 1
    assert json.loads(dayi_json.read_text(encoding="utf-8"))["schema_version"] == 1

    # m9: corrupt attempts.json warning is emitted to stderr even for CSV output
    (ws / "Web" / "xss" / "attempts.json").write_text("{corrupt", encoding="utf-8")
    rep_csv = runner.invoke(cli, ["report", "--format", "csv"])
    assert rep_csv.exit_code == 0
    assert "Warning:" in rep_csv.stderr
    rep_csv_tr = runner.invoke(cli, ["--lang", "tr", "report", "--format", "csv"])
    assert rep_csv_tr.stdout == rep_csv.stdout
    assert "Uyarı:" in rep_csv_tr.stderr



@pytest.mark.parametrize("use_profile", [True, False])
def test_report_preserves_selected_profile_registry(tmp_path: Path, monkeypatch, use_profile: bool) -> None:
    from ctfshitcli.services.profiles import add_profile, get_default_profiles_path

    ws = _make_workspace(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "profiles"))
    monkeypatch.chdir(ws)
    add_profile("fixture", ws)
    registry = get_default_profiles_path()
    before = registry.read_bytes()

    profile_args = ["--profile", "fixture"] if use_profile else []
    result = CliRunner().invoke(cli, ["report", *profile_args, "-o", str(registry)])

    assert result.exit_code == 1 and "selected input file" in result.output
    assert registry.read_bytes() == before


@pytest.mark.parametrize(("filename", "lang", "diagnostic"), [
    (".env.local", "en", "Refusing to overwrite environment file"),
    ("alternate.ENV", "tr", "Ortam dosyasının üzerine yazılamaz"),
])
def test_report_preserves_unselected_env_file(
    tmp_path: Path, monkeypatch, filename: str, lang: str, diagnostic: str,
) -> None:
    ws = _make_workspace(tmp_path)
    monkeypatch.chdir(ws)
    output = tmp_path / filename
    before = b"CTF_URL=https://ctf.example.invalid\nCTF_TOKEN=synthetic_fixture\n"
    output.write_bytes(before)

    result = CliRunner().invoke(cli, ["--lang", lang, "report", "--output", str(output)])

    assert result.exit_code == 1 and diagnostic in result.output
    assert output.read_bytes() == before


def test_report_stderr_sanitizes_metadata_warning(tmp_path: Path, monkeypatch) -> None:
    ws = _make_workspace(tmp_path)
    monkeypatch.chdir(ws)
    bad_dir = ws / "Web" / "fixture-\x1b[2J"
    bad_dir.mkdir()
    (bad_dir / CHALLENGE_META_FILENAME).write_text("{corrupt", encoding="utf-8")

    result = CliRunner().invoke(cli, ["report", "--format", "csv"], color=True)

    assert result.exit_code == 0
    assert "Warning:" in result.output and "fixture-" in result.output
    assert "\x1b[2J" not in result.output
