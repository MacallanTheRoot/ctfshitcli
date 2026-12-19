"""CLI integration tests for ctf submit, ctf bulk, and ctf submissions."""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.cli import cli
from ctfshitcli.submission_history import ATTEMPTS_FILENAME, load_attempts
from ctfshitcli.submission_outcomes import (
    EXIT_AMBIGUOUS,
    EXIT_API_ERROR,
    EXIT_NOT_ACCEPTED,
    EXIT_OK,
    EXIT_RATE_LIMITED_OR_PAUSED,
)
from ctfshitcli.workspace_manager import add_challenge, init_workspace
from tests.fixtures.helpers import strip_ansi
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.fixture
def threaded_mock_ctfd() -> Iterator[MockCTFdServer]:
    """Run MockCTFdServer on a background thread loop so synchronous CliRunner can call it."""
    server = MockCTFdServer()
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def _run() -> None:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(server.start())
        ready.set()
        loop.run_forever()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    ready.wait(timeout=5)
    try:
        yield server
    finally:
        stop_fut = asyncio.run_coroutine_threadsafe(server.stop(), loop)
        stop_fut.result(timeout=5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=5)
        loop.close()


def _init_mock_workspace(ws_dir: Path, mock_server: MockCTFdServer) -> Path:
    ws_dir.mkdir(parents=True, exist_ok=True)
    init_workspace(ws_dir, mock_server.base_url, "ctfd_synthetic_token", "Mock CTF")
    return ws_dir


@pytest.mark.cli
@pytest.mark.integration
def test_cli_submit_exit_codes_and_metadata_isolation(
    cli_runner: CliRunner,
    threaded_mock_ctfd: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_ctfd_server = threaded_mock_ctfd
    ws = _init_mock_workspace(tmp_path / "ws", mock_ctfd_server)
    chal1_dir = add_challenge("web/chal1", challenge_id=1, points=100, workspace_root=ws)["root"]
    chal2_dir = add_challenge("crypto/chal2", challenge_id=2, points=200, workspace_root=ws)["root"]

    monkeypatch.chdir(chal1_dir)

    # 1. Incorrect flag -> exit 1, does NOT mark solved, logs 'incorrect'
    r_inc = cli_runner.invoke(cli, ["submit", "flag{wrong}"])
    assert r_inc.exit_code == EXIT_NOT_ACCEPTED
    meta1 = json.loads((chal1_dir / ".challenge.json").read_text(encoding="utf-8"))
    assert meta1["solved"] is False
    assert load_attempts(chal1_dir)[-1]["result"] == "incorrect"

    # 2. Paused -> exit 3
    mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 200, {"success": True, "data": {"status": "paused", "message": "Paused"}})
    r_paused = cli_runner.invoke(cli, ["submit", "flag{any}"])
    assert r_paused.exit_code == EXIT_RATE_LIMITED_OR_PAUSED

    # 3. 401 API error -> exit 4
    mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 401, {"message": "Bad token"})
    r_err = cli_runner.invoke(cli, ["submit", "flag{any}"])
    assert r_err.exit_code == EXIT_API_ERROR

    # 4. Ambiguous 500 -> exit 5, does NOT mark solved
    mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 500, {"message": "Server err"})
    r_amb = cli_runner.invoke(cli, ["submit", "flag{any}"])
    assert r_amb.exit_code == EXIT_AMBIGUOUS
    meta1 = json.loads((chal1_dir / ".challenge.json").read_text(encoding="utf-8"))
    assert meta1["solved"] is False

    # 5. Explicit --id 2 inside chal1_dir MUST NOT write to chal1's attempts.json or .challenge.json
    before_attempts = len(load_attempts(chal1_dir))
    r_mismatch = cli_runner.invoke(cli, ["submit", "flag{correct}", "--id", "2"])
    assert r_mismatch.exit_code == EXIT_OK
    assert "mismatch" in strip_ansi(r_mismatch.output).lower()
    assert len(load_attempts(chal1_dir)) == before_attempts
    meta1 = json.loads((chal1_dir / ".challenge.json").read_text(encoding="utf-8"))
    assert meta1["solved"] is False

    # 6. already_solved inside chal2_dir marks solved=True without overwriting flag=None
    monkeypatch.chdir(chal2_dir)
    r_already = cli_runner.invoke(cli, ["submit", "flag{already}"])
    assert r_already.exit_code == EXIT_OK
    meta2 = json.loads((chal2_dir / ".challenge.json").read_text(encoding="utf-8"))
    assert meta2["solved"] is True
    assert meta2["flag"] is None

    # 7. Confirmed correct inside chal1_dir marks solved=True and stores flag
    monkeypatch.chdir(chal1_dir)
    r_ok = cli_runner.invoke(cli, ["submit", "flag{correct}"])
    assert r_ok.exit_code == EXIT_OK
    meta1 = json.loads((chal1_dir / ".challenge.json").read_text(encoding="utf-8"))
    assert meta1["solved"] is True
    assert meta1["flag"] == "flag{correct}"


@pytest.mark.cli
@pytest.mark.integration
def test_cli_submit_local_persistence_failure_after_remote_success(
    cli_runner: CliRunner,
    threaded_mock_ctfd: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_ctfd_server = threaded_mock_ctfd
    ws = _init_mock_workspace(tmp_path / "ws", mock_ctfd_server)
    chal_dir = add_challenge("web/persist-warn", challenge_id=1, points=100, workspace_root=ws)["root"]
    monkeypatch.chdir(chal_dir)

    # Corrupt attempts.json so log_attempt returns False after remote success
    (chal_dir / ATTEMPTS_FILENAME).write_text("{corrupt", encoding="utf-8")
    res = cli_runner.invoke(cli, ["submit", "flag{correct}"])
    assert res.exit_code == EXIT_OK
    out = strip_ansi(res.output)
    assert "History Warning" in out
    assert "Correct Flag" in out

    # Oversized/corrupt attempts.json in `ctf submissions` reports error (exit 1) instead of empty
    res_sub = cli_runner.invoke(cli, ["submissions", "--id", "1"])
    assert res_sub.exit_code == 1
    assert "Submission History Error" in strip_ansi(res_sub.output)


@pytest.mark.cli
@pytest.mark.integration
def test_cli_bulk_exit_codes_and_invalid_csv(
    cli_runner: CliRunner,
    threaded_mock_ctfd: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_ctfd_server = threaded_mock_ctfd
    ws = _init_mock_workspace(tmp_path / "ws", mock_ctfd_server)
    monkeypatch.chdir(ws)

    # Empty CSV -> exit 1 with 0 HTTP requests
    empty_csv = ws / "empty.csv"
    empty_csv.write_text("challenge_id,flag\n", encoding="utf-8")
    r_empty = cli_runner.invoke(cli, ["bulk", str(empty_csv), "--no-jitter"])
    assert r_empty.exit_code == EXIT_NOT_ACCEPTED
    assert mock_ctfd_server.requests == []

    # Valid CSV with correct + incorrect -> exit 0
    ok_csv = ws / "ok.csv"
    ok_csv.write_text("challenge_id,flag\n1,flag{correct}\n2,flag{wrong}\n", encoding="utf-8")
    r_ok = cli_runner.invoke(cli, ["bulk", str(ok_csv), "--no-jitter", "--details"])
    assert r_ok.exit_code == EXIT_OK
    assert "Bulk Submission Summary" in strip_ansi(r_ok.output)

    # Bulk hitting ambiguous 500 -> exit 5
    mock_ctfd_server.queue_response("POST", "/api/v1/challenges/attempt", 500, {"message": "boom"})
    r_amb = cli_runner.invoke(cli, ["bulk", str(ok_csv), "--no-jitter"])
    assert r_amb.exit_code == EXIT_AMBIGUOUS


@pytest.mark.cli
def test_ai_dry_run_stops_on_invalid_workspace_config(
    cli_runner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws_bad_ai"
    ws.mkdir()
    secret = "tok_live_ai_preview_canary_9988"
    (ws / ".ctf_config.json").write_text(
        json.dumps(
            {
                "ctf_url": "https://ctf.example.invalid",
                "ctf_token": secret,
                "max_retries": 11,
            }
        ),
        encoding="utf-8",
    )
    (ws / f"notes_{secret}.txt").write_text("hello", encoding="utf-8")
    monkeypatch.chdir(ws)

    res = cli_runner.invoke(cli, ["ai", "analyze", "--dry-run"])
    out = strip_ansi(res.output)
    assert res.exit_code == 1
    assert "Configuration Invalid" in out
    assert secret not in out


@pytest.mark.parametrize(("event_url", "explicit_id", "expect_client"), [
    ("https://other-event.example.invalid", False, False),
    ("https://workspace.example.invalid:443", False, True),
    ("https://other-event.example.invalid", True, True),
])
def test_submit_auto_id_requires_matching_explicit_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    event_url: str,
    explicit_id: bool,
    expect_client: bool,
) -> None:
    from ctfshitcli import cli_context

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    init_workspace(workspace, "https://workspace.example.invalid", "ctfd_synthetic_token", "Fixture")
    challenge = add_challenge("web/fixture", challenge_id=12, workspace_root=workspace)["root"]
    env_file = tmp_path / "event.env"
    env_file.write_text(f"CTF_URL={event_url}\nCTF_TOKEN=ctfd_fixture_only\n", encoding="utf-8")
    monkeypatch.chdir(challenge)

    class ClientBoundaryReached(Exception):
        pass

    def stop_before_client(config: object) -> None:
        raise ClientBoundaryReached

    monkeypatch.setattr(cli_context, "make_client", stop_before_client)
    options = ["--id", "12"] if explicit_id else []
    result = CliRunner().invoke(cli, ["--env", str(env_file), "submit", "fixture", *options])
    if expect_client:
        assert isinstance(result.exception, ClientBoundaryReached)
    else:
        assert result.exit_code == EXIT_NOT_ACCEPTED
        assert "Explicit Challenge ID Required" in result.output
        assert "selected --env" in result.output


@pytest.mark.parametrize("scenario", [
    "different-event", "unknown-event", "changed-local-id", "local-removed", "detached", "detached-inferred",
    "detached-bound", "detached-tr",
])
def test_submit_preserves_nonmatching_local_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    from contextlib import asynccontextmanager

    from ctfshitcli import cli_context
    from ctfshitcli.flag_submitter import FlagSubmitter
    from ctfshitcli.models import FlagSubmissionResult
    from ctfshitcli.submission_outcomes import SubmissionOutcome
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    init_workspace(workspace, "https://original.example.invalid", "ctfd_synthetic_token", "Fixture")
    challenge = add_challenge("web/fixture", challenge_id=12, workspace_root=workspace)["root"]
    metadata = challenge / ".challenge.json"
    env_file = tmp_path / "other.env"
    if scenario == "detached-bound":
        bound = {**json.loads(metadata.read_bytes()), PORTABLE_EVENT_ORIGIN_KEY: "https://other.example.invalid"}
        metadata.write_text(json.dumps(bound), encoding="utf-8")
    if scenario.startswith("detached"):
        (workspace / ".ctf_config.json").unlink()
    if scenario == "unknown-event":
        (workspace / ".ctf_config.json").write_text('{"ctf_name":"Legacy fixture"}', encoding="utf-8")
    original = metadata.read_bytes()
    env_host = "original" if scenario in ("changed-local-id", "local-removed") else "other"
    env_file.write_text(f"CTF_URL=https://{env_host}.example.invalid\nCTF_TOKEN=ctfd_fixture_only\n", encoding="utf-8")
    monkeypatch.chdir(challenge)
    refreshed = json.dumps({**json.loads(original), "id": 13}).encode("utf-8")

    @asynccontextmanager
    async def fake_client(config: object):
        yield None

    async def fake_submit(self: FlagSubmitter, challenge_id: int, flag: str) -> FlagSubmissionResult:
        assert challenge_id == 12
        if scenario == "changed-local-id":
            metadata.write_bytes(refreshed)
        elif scenario == "local-removed":
            metadata.unlink()
        return FlagSubmissionResult(
            challenge_id, "Other fixture", flag, success=True, correct=True, outcome=SubmissionOutcome.CORRECT
        )

    monkeypatch.setattr(cli_context, "make_client", fake_client)
    monkeypatch.setattr(FlagSubmitter, "submit_single_flag", fake_submit)
    id_option = [] if scenario == "detached-inferred" else ["--id", "12"]
    lang_option = ["--lang", "tr"] if scenario == "detached-tr" else []
    result = CliRunner().invoke(cli, [*lang_option, "--env", str(env_file), "submit", "fixture", *id_option])

    assert result.exit_code == EXIT_OK, result.output
    if scenario == "changed-local-id":
        assert "belongs to challenge #13" in result.output
        assert metadata.read_bytes() == refreshed
    elif scenario == "local-removed":
        assert "metadata disappeared after submission" in result.output
        assert not metadata.exists()
    elif scenario == "detached-bound":
        assert json.loads(metadata.read_bytes())["solved"] is True
        assert (challenge / ATTEMPTS_FILENAME).is_file()
        return
    else:
        expected_warning = (
            "Yerel gönderim dosyaları korunur" if scenario == "detached-tr" else "Local submission files are preserved"
        )
        assert expected_warning in result.output
        assert metadata.read_bytes() == original
    assert not (challenge / ATTEMPTS_FILENAME).exists()


@pytest.mark.parametrize(("selection", "standalone"), [
    ("default", False), ("same-explicit", False), ("foreign-explicit", False),
    ("default", True), ("same-explicit", True), ("foreign-explicit", True),
    ("same-explicit-url-only-default", False),
])
def test_submit_matches_the_effective_event_in_a_legacy_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, selection: str, standalone: bool,
) -> None:
    from contextlib import asynccontextmanager

    from ctfshitcli import cli_context
    from ctfshitcli.flag_submitter import FlagSubmitter
    from ctfshitcli.models import FlagSubmissionResult
    from ctfshitcli.submission_outcomes import SubmissionOutcome

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    init_workspace(workspace, "https://event.example.invalid", "ctfd_synthetic_fixture", "Fixture")
    challenge = add_challenge("web/fixture", challenge_id=12, workspace_root=workspace)["root"]
    workspace_config = workspace / ".ctf_config.json"
    if standalone:
        workspace_config.unlink()
    else:
        workspace_config.write_text('{"ctf_name":"Legacy fixture"}', encoding="utf-8")
    default_env = challenge / ".env"
    same_event_url = "CTF_URL=https://event.example.invalid\n"
    credential = "CTF_TOKEN=ctfd_synthetic_fixture\n"
    default_env.write_text(
        same_event_url if selection == "same-explicit-url-only-default" else same_event_url + credential,
        encoding="utf-8",
    )
    same_event_env = tmp_path / "same.env"
    same_event_env.write_text(same_event_url + credential, encoding="utf-8")
    foreign_env = tmp_path / "other.env"
    foreign_env.write_text("CTF_URL=https://other.example.invalid\nCTF_TOKEN=ctfd_synthetic_fixture\n", encoding="utf-8")
    monkeypatch.chdir(challenge)

    @asynccontextmanager
    async def fake_client(config: object):
        assert selection != "foreign-explicit" or standalone
        yield None

    async def fake_submit(self: FlagSubmitter, challenge_id: int, flag: str) -> FlagSubmissionResult:
        assert challenge_id == 12
        return FlagSubmissionResult(challenge_id, "Fixture", flag, success=True, outcome=SubmissionOutcome.CORRECT)

    monkeypatch.setattr(cli_context, "make_client", fake_client)
    monkeypatch.setattr(FlagSubmitter, "submit_single_flag", fake_submit)
    selected_paths = {
        "same-explicit": default_env,
        "foreign-explicit": foreign_env,
        "same-explicit-url-only-default": same_event_env,
    }
    options = ["--env", str(selected_paths[selection])] if selection in selected_paths else []
    explicit_id = ["--id", "12"] if selection == "same-explicit-url-only-default" else []
    result = CliRunner().invoke(cli, [*options, "submit", "fixture", *explicit_id])
    allowed = selection != "foreign-explicit"

    assert result.exit_code == (EXIT_OK if allowed or standalone else EXIT_NOT_ACCEPTED), result.output
    assert json.loads((challenge / ".challenge.json").read_bytes())["solved"] is allowed
    assert (challenge / ATTEMPTS_FILENAME).exists() is allowed


@pytest.mark.parametrize("event_source", ["process", "marker", "conflicting-process", "blank-default"])
def test_legacy_explicit_submit_uses_independent_event_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, event_source: str,
) -> None:
    from contextlib import asynccontextmanager

    from ctfshitcli import cli_context
    from ctfshitcli.flag_submitter import FlagSubmitter
    from ctfshitcli.models import FlagSubmissionResult
    from ctfshitcli.submission_outcomes import SubmissionOutcome
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    origin = "https://event.example.invalid"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    init_workspace(workspace, origin, "synthetic_fixture", "Fixture")
    (workspace / ".ctf_config.json").write_text('{"ctf_name":"Legacy fixture"}', encoding="utf-8")
    challenge = add_challenge("web/fixture", challenge_id=12, workspace_root=workspace)["root"]
    metadata = challenge / ".challenge.json"
    if event_source in ("marker", "conflicting-process"):
        original = json.loads(metadata.read_bytes())
        metadata.write_text(json.dumps({**original, PORTABLE_EVENT_ORIGIN_KEY: origin}), encoding="utf-8")
    if event_source != "marker":
        process_url = "https://different.example.invalid" if event_source == "conflicting-process" else origin
        monkeypatch.setenv("CTF_URL", process_url)
    original_meta = metadata.read_bytes()
    selected = tmp_path / "selected.env"
    selected.write_text(f"CTF_URL={origin}\nCTF_TOKEN=synthetic_fixture\n", encoding="utf-8")
    monkeypatch.chdir(challenge)
    if event_source == "blank-default":
        (challenge / ".env").write_text("CTF_URL=\n", encoding="utf-8")

    @asynccontextmanager
    async def fake_client(config: object):
        yield None

    async def fake_submit(self: FlagSubmitter, challenge_id: int, flag: str) -> FlagSubmissionResult:
        assert challenge_id == 12
        return FlagSubmissionResult(challenge_id, "Fixture", flag, success=True, outcome=SubmissionOutcome.CORRECT)

    monkeypatch.setattr(cli_context, "make_client", fake_client)
    monkeypatch.setattr(FlagSubmitter, "submit_single_flag", fake_submit)
    options = [] if event_source == "process" else ["--id", "12"]
    result = CliRunner().invoke(cli, ["--env", str(selected), "submit", "fixture", *options])

    assert result.exit_code == EXIT_OK, result.output
    writable = event_source in ("process", "marker")
    assert (challenge / ATTEMPTS_FILENAME).exists() is writable
    assert json.loads(metadata.read_bytes())["solved"] is writable
    if not writable:
        assert metadata.read_bytes() == original_meta


def test_submit_rechecks_legacy_default_event_after_remote_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextlib import asynccontextmanager

    from ctfshitcli import cli_context
    from ctfshitcli.flag_submitter import FlagSubmitter
    from ctfshitcli.models import FlagSubmissionResult
    from ctfshitcli.submission_outcomes import SubmissionOutcome

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    init_workspace(workspace, "https://event.example.invalid", "synthetic_fixture", "Fixture")
    (workspace / ".ctf_config.json").write_text('{"ctf_name":"Legacy fixture"}', encoding="utf-8")
    challenge = add_challenge("web/fixture", challenge_id=12, workspace_root=workspace)["root"]
    metadata = challenge / ".challenge.json"
    original_meta = metadata.read_bytes()
    default_env = challenge / ".env"
    default_env.write_text("CTF_URL=https://event.example.invalid\n", encoding="utf-8")
    selected_env = tmp_path / "selected.env"
    selected_env.write_text(
        "CTF_URL=https://event.example.invalid\nCTF_TOKEN=synthetic_fixture\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(challenge)

    @asynccontextmanager
    async def fake_client(config: object):
        yield None

    async def fake_submit(self: FlagSubmitter, challenge_id: int, flag: str) -> FlagSubmissionResult:
        assert challenge_id == 12
        default_env.write_text("CTF_URL=https://changed.example.invalid\n", encoding="utf-8")
        return FlagSubmissionResult(challenge_id, "Fixture", flag, success=True, outcome=SubmissionOutcome.CORRECT)

    monkeypatch.setattr(cli_context, "make_client", fake_client)
    monkeypatch.setattr(FlagSubmitter, "submit_single_flag", fake_submit)

    result = CliRunner().invoke(cli, ["--env", str(selected_env), "submit", "fixture", "--id", "12"])

    assert result.exit_code == EXIT_OK, result.output
    assert "The selected event does not match this workspace" in " ".join(result.output.split())
    assert metadata.read_bytes() == original_meta
    assert not (challenge / ATTEMPTS_FILENAME).exists()


@pytest.mark.parametrize("outcome_name", ["CORRECT", "ALREADY_SOLVED"])
def test_submit_rechecks_event_binding_at_local_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome_name: str
) -> None:
    from contextlib import asynccontextmanager

    from ctfshitcli import cli_context
    from ctfshitcli.flag_submitter import FlagSubmitter
    from ctfshitcli.models import FlagSubmissionResult
    from ctfshitcli.services import submissions
    from ctfshitcli.submission_outcomes import SubmissionOutcome
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    origin = "https://original.example.invalid"
    init_workspace(workspace, origin, "ctfd_synthetic_token", "Fixture")
    challenge = add_challenge("web/fixture", challenge_id=12, workspace_root=workspace)["root"]
    metadata = challenge / ".challenge.json"
    original = json.loads(metadata.read_bytes())
    metadata.write_text(json.dumps({**original, PORTABLE_EVENT_ORIGIN_KEY: origin}), encoding="utf-8")
    replacement = json.dumps({**original, PORTABLE_EVENT_ORIGIN_KEY: "https://other.example.invalid"})
    monkeypatch.chdir(challenge)
    persist = submissions.persist_local_submission_result

    @asynccontextmanager
    async def fake_client(config: object):
        yield None

    async def fake_submit(self: FlagSubmitter, challenge_id: int, flag: str) -> FlagSubmissionResult:
        return FlagSubmissionResult(challenge_id, "Fixture", flag, success=True, outcome=SubmissionOutcome[outcome_name])

    def replace_before_write(**kwargs):
        metadata.write_text(replacement, encoding="utf-8")
        return persist(**kwargs)

    monkeypatch.setattr(cli_context, "make_client", fake_client)
    monkeypatch.setattr(FlagSubmitter, "submit_single_flag", fake_submit)
    monkeypatch.setattr(submissions, "persist_local_submission_result", replace_before_write)
    result = CliRunner().invoke(cli, ["submit", "fixture", "--id", "12"])

    assert result.exit_code == EXIT_OK, result.output
    assert metadata.read_text(encoding="utf-8") == replacement
    assert not (challenge / ATTEMPTS_FILENAME).exists()
    assert "event binding changed before local update" in result.output


def test_submit_revalidates_inferred_id_against_a_restored_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextlib import asynccontextmanager

    from ctfshitcli import cli_context
    from ctfshitcli.flag_submitter import FlagSubmitter
    from ctfshitcli.services import submissions
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    origin = "https://event.example.invalid"
    init_workspace(workspace, origin, "ctfd_synthetic_fixture", "Fixture")
    challenge = add_challenge("web/fixture", challenge_id=12, workspace_root=workspace)["root"]
    metadata = challenge / ".challenge.json"
    replacement = json.dumps({**json.loads(metadata.read_bytes()), PORTABLE_EVENT_ORIGIN_KEY: origin})
    monkeypatch.chdir(challenge)
    submit = submissions.submit_manual_flag

    @asynccontextmanager
    async def inert_client(config: object):
        yield None

    async def replace_before_revalidation(*args, **kwargs):
        metadata.write_text(replacement, encoding="utf-8")
        return await submit(*args, **kwargs)

    async def unexpected_submit(*args, **kwargs):
        pytest.fail("The restored metadata must be refused before submitting")

    monkeypatch.setattr(cli_context, "make_client", inert_client)
    monkeypatch.setattr(submissions, "submit_manual_flag", replace_before_revalidation)
    monkeypatch.setattr(FlagSubmitter, "submit_single_flag", unexpected_submit)
    result = CliRunner().invoke(cli, ["submit", "fixture"])

    assert result.exit_code == EXIT_NOT_ACCEPTED, result.output
    assert "inferred local challenge changed" in result.output
    assert metadata.read_text(encoding="utf-8") == replacement
    assert not (challenge / ATTEMPTS_FILENAME).exists()


@pytest.mark.parametrize("lang", ["en", "tr"])
@pytest.mark.parametrize("explicit_id", [False, True])
def test_submit_unbound_restored_challenge_localizes_event_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lang: str, explicit_id: bool,
) -> None:
    from contextlib import asynccontextmanager

    from ctfshitcli import cli_context
    from ctfshitcli.flag_submitter import FlagSubmitter
    from ctfshitcli.models import FlagSubmissionResult
    from ctfshitcli.submission_outcomes import SubmissionOutcome
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    challenge = tmp_path / "standalone"
    challenge.mkdir()
    metadata = challenge / ".challenge.json"
    original = json.dumps({"id": 12, PORTABLE_EVENT_ORIGIN_KEY: None})
    metadata.write_text(original, encoding="utf-8")
    env_file = tmp_path / "selected.env"
    env_file.write_text("CTF_URL=https://fixture.example.invalid\nCTF_TOKEN=ctfd_fixture_only\n", encoding="utf-8")
    monkeypatch.chdir(challenge)

    @asynccontextmanager
    async def fake_client(config: object):
        assert explicit_id, "An inferred ID must be rejected before constructing the client"
        yield None

    async def fake_submit(self: FlagSubmitter, challenge_id: int, flag: str) -> FlagSubmissionResult:
        assert challenge_id == 12
        return FlagSubmissionResult(challenge_id, "Fixture", flag, success=True, outcome=SubmissionOutcome.CORRECT)

    monkeypatch.setattr(cli_context, "make_client", fake_client)
    monkeypatch.setattr(FlagSubmitter, "submit_single_flag", fake_submit)
    id_args = ["--id", "12"] if explicit_id else []
    result = CliRunner().invoke(cli, ["--lang", lang, "--env", str(env_file), "submit", "fixture", *id_args])

    assert result.exit_code == (EXIT_OK if explicit_id else EXIT_NOT_ACCEPTED), result.output
    expected = {
        ("en", False): ("Challenge ID Required", "Provide --id."),
        ("tr", False): ("Soru Kimliği Gerekli", "--id kullanın."),
        ("en", True): ("Local Challenge Mismatch", "Local files are preserved."),
        ("tr", True): ("Yerel Soru Uyuşmazlığı", "Yerel dosyalar korunur."),
    }
    assert all(message in result.output for message in expected[lang, explicit_id])
    assert metadata.read_text(encoding="utf-8") == original
    assert not (challenge / ATTEMPTS_FILENAME).exists()
