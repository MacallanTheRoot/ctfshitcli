"""Unit tests for WatchDaemon state machine, deduplication, resource bounds, and lifecycle."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from watchdog.events import DirModifiedEvent, FileCreatedEvent, FileModifiedEvent, FileMovedEvent

from ctfshitcli.api_client import (
    AmbiguousRequestError,
    APIError,
    AuthenticationError,
    RateLimitError,
    ResponseValidationError,
    ServerError,
)
from ctfshitcli.config_manager import resolve_config
from ctfshitcli.submission_history import load_attempts_result
from ctfshitcli.submission_outcomes import SubmissionOutcome
from ctfshitcli.watch_daemon import (
    DEFAULT_PATTERN,
    FlagFileHandler,
    WatcherLimits,
    WatcherSubmissionState,
    compile_flag_extractor,
    validate_watch_workspace_config,
)
from ctfshitcli.workspace_manager import add_challenge, update_challenge_meta


def _make_handler(
    temp_workspace: Path,
    submit_mock: Any,
    *,
    pattern: str = DEFAULT_PATTERN,
    limits: WatcherLimits | None = None,
    clock: Any = None,
    watch_root: Path | None = None,
) -> FlagFileHandler:
    cfg = resolve_config()
    mock_api = MagicMock()
    mock_api.submit_flag = submit_mock
    return FlagFileHandler(
        loop=asyncio.get_running_loop(),
        api_client=mock_api,
        config=cfg,
        pattern=pattern,
        watch_root=watch_root if watch_root is not None else temp_workspace,
        limits=limits or WatcherLimits(debounce_seconds=0.0),
        clock=clock or (lambda: 100.0),
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    ("response", "expected_state", "expected_solved", "expected_result"),
    [
        ({"success": True, "data": {"status": "correct", "message": "Correct!"}}, WatcherSubmissionState.CONFIRMED_CORRECT, True, "correct"),
        ({"success": True, "data": {"status": "incorrect", "message": "Wrong!"}}, WatcherSubmissionState.CONFIRMED_INCORRECT, False, "incorrect"),
        ({"success": True, "data": {"status": "already_solved", "message": "Already!"}}, WatcherSubmissionState.ALREADY_SOLVED, True, "already_solved"),
        ({"success": True, "data": {"status": "paused", "message": "Paused"}}, WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION, False, "paused"),
        ({"success": True, "data": {"status": "ratelimited", "message": "Slow down"}}, WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION, False, "ratelimited"),
        ({"success": True, "data": {"status": "mystery"}}, WatcherSubmissionState.INDETERMINATE_REMOTE, False, "unknown"),
        ("not-a-dict", WatcherSubmissionState.INDETERMINATE_REMOTE, False, "unknown"),
    ],
)
async def test_watcher_submission_response_outcomes(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
    response: Any,
    expected_state: WatcherSubmissionState,
    expected_solved: bool,
    expected_result: str,
) -> None:
    chal_dir = add_challenge("web/chal1", challenge_id=10, points=100, workspace_root=temp_workspace)["root"]
    if expected_state == WatcherSubmissionState.ALREADY_SOLVED:
        update_challenge_meta(chal_dir, flag="flag{verified_old}")
    flag_file = chal_dir / "flag.txt"
    flag_file.write_text("flag{test_flag}", encoding="utf-8")

    monkeypatch.chdir(temp_workspace)
    handler = _make_handler(temp_workspace, AsyncMock(return_value=response))
    state = await handler._submit_async(flag_file, "flag{test_flag}")
    assert state == expected_state

    meta = json.loads((chal_dir / ".challenge.json").read_text(encoding="utf-8"))
    assert meta["solved"] is expected_solved
    if expected_state == WatcherSubmissionState.ALREADY_SOLVED:
        # Must NOT overwrite previously verified flag on already_solved
        assert meta["flag"] == "flag{verified_old}"
    elif expected_state == WatcherSubmissionState.CONFIRMED_CORRECT:
        assert meta["flag"] == "flag{test_flag}"

    hist = load_attempts_result(chal_dir)
    assert hist.status == "ok"
    assert hist.attempts[-1]["result"] == expected_result
    assert hist.attempts[-1]["source"] == "watch"


@pytest.mark.unit
@pytest.mark.parametrize(
    ("exc", "expected_state", "expected_outcome"),
    [
        (RateLimitError("429", retry_after=12.0), WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION, SubmissionOutcome.RATELIMITED),
        (AuthenticationError("401"), WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION, SubmissionOutcome.ERROR),
        (APIError("400", status_code=400), WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION, SubmissionOutcome.ERROR),
        (APIError("generic unknown error"), WatcherSubmissionState.INDETERMINATE_REMOTE, SubmissionOutcome.ERROR),
        (AmbiguousRequestError("timeout"), WatcherSubmissionState.INDETERMINATE_REMOTE, SubmissionOutcome.UNKNOWN),
        (ServerError("500", status_code=500), WatcherSubmissionState.INDETERMINATE_REMOTE, SubmissionOutcome.UNKNOWN),
        (ResponseValidationError("bad json"), WatcherSubmissionState.INDETERMINATE_REMOTE, SubmissionOutcome.UNKNOWN),
    ],
)
async def test_watcher_exception_classification_and_quarantine(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc: Exception,
    expected_state: WatcherSubmissionState,
    expected_outcome: SubmissionOutcome,
) -> None:
    chal_dir = add_challenge("web/chal-exc", challenge_id=11, points=100, workspace_root=temp_workspace)["root"]
    flag_file = chal_dir / "flag.txt"
    flag_file.write_text("flag{exc_test}", encoding="utf-8")

    monkeypatch.chdir(temp_workspace)
    clock_val = {"t": 100.0}
    submit_mock = AsyncMock(side_effect=exc)
    handler = _make_handler(temp_workspace, submit_mock, clock=lambda: clock_val["t"])
    state = await handler._submit_async(flag_file, "flag{exc_test}", file_signature=(1, 1, 1, 1, 14), observed_at=100.0)
    assert state == expected_state

    entry = handler.get_dedup_state(11, "flag{exc_test}")
    assert entry is not None
    assert entry.remote_outcome == expected_outcome

    # Ambiguous outcomes stay quarantined even after time advances & file is edited
    if expected_state == WatcherSubmissionState.INDETERMINATE_REMOTE:
        clock_val["t"] = 999.0
        res2 = await handler._submit_async(flag_file, "flag{exc_test}", file_signature=(1, 1, 2, 2, 14), observed_at=999.0)
        assert res2 is None
        assert submit_mock.await_count == 1


@pytest.mark.unit
async def test_watcher_429_suppresses_duplicates_and_allows_genuine_later_edit(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal_dir = add_challenge("web/chal-429", challenge_id=12, points=100, workspace_root=temp_workspace)["root"]
    flag_file = chal_dir / "flag.txt"
    flag_file.write_text("flag{retry_me}", encoding="utf-8")
    monkeypatch.chdir(temp_workspace)

    clock_val = {"t": 100.0}
    submit_mock = AsyncMock(
        side_effect=[
            RateLimitError("429", retry_after=10.0),
            {"success": True, "data": {"status": "correct", "message": "Accepted"}},
        ]
    )
    handler = _make_handler(temp_workspace, submit_mock, clock=lambda: clock_val["t"])

    # Duplicate created/modified notifications with same timestamp/sig -> only 1 POST
    handler.on_created(FileCreatedEvent(str(flag_file)))
    handler.on_modified(FileModifiedEvent(str(flag_file)))
    await handler.wait_idle(timeout=2.0)
    assert submit_mock.await_count == 1

    # Duplicate burst before cooldown expires -> suppressed
    clock_val["t"] = 105.0
    flag_file.write_text("flag{retry_me} ", encoding="utf-8")
    handler.on_modified(FileModifiedEvent(str(flag_file)))
    await handler.wait_idle(timeout=2.0)
    assert submit_mock.await_count == 1

    # After cooldown expires with genuine new edit -> eligible and succeeds
    clock_val["t"] = 111.0
    flag_file.write_text("flag{retry_me}\n", encoding="utf-8")
    handler.on_modified(FileModifiedEvent(str(flag_file)))
    await handler.wait_idle(timeout=2.0)
    assert submit_mock.await_count == 2
    entry = handler.get_dedup_state(12, "flag{retry_me}")
    assert entry is not None and entry.state == WatcherSubmissionState.CONFIRMED_CORRECT
    await handler.shutdown()


@pytest.mark.unit
async def test_watcher_atomic_moved_event_and_same_flag_different_challenges(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    c1 = add_challenge("web/c1", challenge_id=1, points=100, workspace_root=temp_workspace)["root"]
    c2 = add_challenge("web/c2", challenge_id=2, points=200, workspace_root=temp_workspace)["root"]
    monkeypatch.chdir(temp_workspace)

    submit_mock = AsyncMock(return_value={"success": True, "data": {"status": "correct", "message": "OK"}})
    handler = _make_handler(temp_workspace, submit_mock)

    tmp1 = c1 / "flag.tmp"
    flag1 = c1 / "flag.txt"
    tmp1.write_text("flag{shared_text}", encoding="utf-8")
    tmp1.rename(flag1)
    handler.on_moved(FileMovedEvent(str(tmp1), str(flag1)))

    # Directory & unrelated filename events are ignored
    handler.on_modified(DirModifiedEvent(str(c1)))
    (c2 / "notes.txt").write_text("flag{ignored}", encoding="utf-8")
    handler.on_created(FileCreatedEvent(str(c2 / "notes.txt")))

    flag2 = c2 / "flag.txt"
    flag2.write_text("flag{shared_text}", encoding="utf-8")
    handler.on_created(FileCreatedEvent(str(flag2)))

    await handler.wait_idle(timeout=2.0)
    assert submit_mock.await_count == 2
    await handler.shutdown()


@pytest.mark.unit
async def test_watcher_metadata_identity_and_filesystem_safety_rejections(
    temp_workspace: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)
    submit_mock = AsyncMock(return_value={"success": True, "data": {"status": "correct", "message": "OK"}})
    handler = _make_handler(temp_workspace, submit_mock, limits=WatcherLimits(max_flag_file_bytes=32, debounce_seconds=0.0))

    # 1. Missing metadata
    no_meta = temp_workspace / "web" / "nometa"
    no_meta.mkdir(parents=True)
    (no_meta / "flag.txt").write_text("flag{nometa}", encoding="utf-8")
    handler.on_created(FileCreatedEvent(str(no_meta / "flag.txt")))

    # 2. Invalid challenge ID (bool)
    bad_id = add_challenge("web/badid", challenge_id=5, points=100, workspace_root=temp_workspace)["root"]
    (bad_id / ".challenge.json").write_text(json.dumps({"id": True, "name": "Bad"}), encoding="utf-8")
    (bad_id / "flag.txt").write_text("flag{badid}", encoding="utf-8")
    handler.on_created(FileCreatedEvent(str(bad_id / "flag.txt")))

    # 3. Oversized flag.txt
    big_dir = add_challenge("web/big", challenge_id=6, points=100, workspace_root=temp_workspace)["root"]
    (big_dir / "flag.txt").write_text("flag{" + ("x" * 100) + "}", encoding="utf-8")
    handler.on_created(FileCreatedEvent(str(big_dir / "flag.txt")))

    # 4. Invalid UTF-8
    utf_dir = add_challenge("web/badutf", challenge_id=7, points=100, workspace_root=temp_workspace)["root"]
    (utf_dir / "flag.txt").write_bytes(b"\xff\xfe\xfdflag{x}")
    handler.on_created(FileCreatedEvent(str(utf_dir / "flag.txt")))

    # 5. Symlink and FIFO rejection
    if os.name == "posix":
        outside = tmp_path / "outside_flag.txt"
        outside.write_text("flag{outside}", encoding="utf-8")
        sym_dir = add_challenge("web/sym", challenge_id=8, points=100, workspace_root=temp_workspace)["root"]
        (sym_dir / "flag.txt").symlink_to(outside)
        handler.on_created(FileCreatedEvent(str(sym_dir / "flag.txt")))

        fifo_dir = add_challenge("web/fifo", challenge_id=9, points=100, workspace_root=temp_workspace)["root"]
        os.mkfifo(fifo_dir / "flag.txt")
        handler.on_created(FileCreatedEvent(str(fifo_dir / "flag.txt")))

    await handler.wait_idle(timeout=2.0)
    assert submit_mock.await_count == 0
    await handler.shutdown()


@pytest.mark.unit
async def test_watcher_changed_metadata_identity_in_flight_does_not_mutate_unrelated_challenge(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal_dir = add_challenge("web/swap", challenge_id=20, points=100, workspace_root=temp_workspace)["root"]
    flag_file = chal_dir / "flag.txt"
    flag_file.write_text("flag{swap}", encoding="utf-8")
    monkeypatch.chdir(temp_workspace)

    async def _slow_submit(cid: int, flag: str) -> dict[str, Any]:
        # Swap .challenge.json id while POST is in flight
        (chal_dir / ".challenge.json").write_text(json.dumps({"id": 999, "name": "Other", "solved": False}), encoding="utf-8")
        return {"success": True, "data": {"status": "correct", "message": "OK"}}

    handler = _make_handler(temp_workspace, AsyncMock(side_effect=_slow_submit))
    state = await handler._submit_async(flag_file, "flag{swap}")
    assert state == WatcherSubmissionState.LOCAL_PERSISTENCE_FAILURE
    meta = json.loads((chal_dir / ".challenge.json").read_text(encoding="utf-8"))
    assert meta["id"] == 999
    assert meta["solved"] is False
    assert load_attempts_result(chal_dir).status == "missing"


@pytest.mark.unit
async def test_watcher_resource_bounds_and_fail_closed_dedup_capacity(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal_dir = add_challenge("web/bounds", challenge_id=30, points=100, workspace_root=temp_workspace)["root"]
    monkeypatch.chdir(temp_workspace)

    # Max matches per event = 2, max_dedup_entries = 2
    submit_mock = AsyncMock(return_value={"success": True, "data": {"status": "incorrect", "message": "No"}})
    limits = WatcherLimits(
        max_matches_per_event=2,
        max_dedup_entries=2,
        max_pending_events=2,
        debounce_seconds=0.0,
    )
    handler = _make_handler(temp_workspace, submit_mock, limits=limits)
    (chal_dir / "flag.txt").write_text("flag{a} flag{b} flag{c}", encoding="utf-8")
    handler.on_created(FileCreatedEvent(str(chal_dir / "flag.txt")))
    await handler.wait_idle(timeout=2.0)
    assert submit_mock.await_count == 2  # capped by max_matches_per_event=2

    # Dedup capacity reached (2 terminal entries): 3rd flag must fail closed without evicting or replaying
    (chal_dir / "flag.txt").write_text("flag{d}", encoding="utf-8")
    handler.on_modified(FileModifiedEvent(str(chal_dir / "flag.txt")))
    await handler.wait_idle(timeout=2.0)
    assert submit_mock.await_count == 2
    await handler.shutdown()


@pytest.mark.unit
async def test_watcher_persistence_and_notification_failures_do_not_alter_remote_result(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal_dir = add_challenge("web/notif", challenge_id=40, points=100, workspace_root=temp_workspace)["root"]
    flag_file = chal_dir / "flag.txt"
    flag_file.write_text("flag{notif}", encoding="utf-8")
    monkeypatch.chdir(temp_workspace)

    cfg = resolve_config()
    cfg.config.discord_webhook_url = "https://discord.com/api/webhooks/123456/abcdef"
    mock_api = MagicMock()
    mock_api.submit_flag = AsyncMock(return_value={"success": True, "data": {"status": "correct", "message": "OK"}})
    handler = FlagFileHandler(loop=asyncio.get_running_loop(), api_client=mock_api, config=cfg)

    with patch("ctfshitcli.watch_daemon.send_flag_notification", side_effect=RuntimeError("discord down")):
        state = await handler._submit_async(flag_file, "flag{notif}")
    assert state == WatcherSubmissionState.CONFIRMED_CORRECT
    assert load_attempts_result(chal_dir).status == "ok"

    # History failure still reports LOCAL_PERSISTENCE_FAILURE without replaying
    flag_file2 = chal_dir / "flag2.txt"
    with patch("ctfshitcli.watch_daemon.log_attempt", return_value=False):
        state2 = await handler._submit_async(flag_file2, "flag{histfail}")
    assert state2 == WatcherSubmissionState.LOCAL_PERSISTENCE_FAILURE


@pytest.mark.unit
async def test_watcher_cancellation_and_clean_bounded_shutdown(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal_dir = add_challenge("web/cancel", challenge_id=50, points=100, workspace_root=temp_workspace)["root"]
    flag_file = chal_dir / "flag.txt"
    flag_file.write_text("flag{cancel_me}", encoding="utf-8")
    monkeypatch.chdir(temp_workspace)

    entered = asyncio.Event()
    gate = asyncio.Event()

    async def _blocking_submit(cid: int, flag: str) -> dict[str, Any]:
        entered.set()
        await gate.wait()
        return {"success": True, "data": {"status": "correct", "message": "OK"}}

    handler = _make_handler(
        temp_workspace,
        AsyncMock(side_effect=_blocking_submit),
        limits=WatcherLimits(debounce_seconds=0.0, shutdown_timeout_seconds=0.1),
    )
    handler.on_created(FileCreatedEvent(str(flag_file)))
    await asyncio.wait_for(entered.wait(), timeout=2.0)

    # Shutdown cancels the blocked in-flight task cleanly and quarantines it
    await handler.shutdown(timeout=0.1)
    entry = handler.get_dedup_state(50, "flag{cancel_me}")
    assert entry is not None
    assert entry.state == WatcherSubmissionState.INDETERMINATE_REMOTE


@pytest.mark.unit
def test_watcher_pattern_safety_and_workspace_identity_validation(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(temp_workspace)
    cfg = resolve_config()

    # Invalid custom regex fails before observer starts
    with pytest.raises(ValueError, match="Invalid watch regex"):
        compile_flag_extractor(cfg, "[unclosed")

    # Capturing group returns full match, not just group 1
    _, ext_cap = compile_flag_extractor(cfg, r"CTF\{(inner)\}")
    matched, _ = ext_cap("CTF{inner}")
    assert matched == ["CTF{inner}"]

    # Punctuation-leading flag_format & Unicode
    cfg.config.flag_format = "[flag]{}"
    _, ext_fmt = compile_flag_extractor(cfg, DEFAULT_PATTERN)
    matched_fmt, _ = ext_fmt("noise [flag]{ünîçødé} [flag]{} end")
    assert matched_fmt == ["[flag]{ünîçødé}"]

    # Workspace/event identity mismatch rejected
    env_file = temp_workspace / ".env"
    env_file.write_text("CTF_URL=https://other-event.example/challenges\nCTF_TOKEN=ctfd_other\n", encoding="utf-8")
    from ctfshitcli.config_manager import load_from_env

    other_cfg = load_from_env(env_file)
    with pytest.raises(ValueError, match="does not match"):
        validate_watch_workspace_config(other_cfg, temp_workspace)


@pytest.mark.unit
async def test_watcher_limits_validation_queue_saturation_and_non_posix_fallback(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="positive integer"):
        WatcherLimits(max_flag_file_bytes=0)
    with pytest.raises(ValueError, match="positive integer"):
        WatcherLimits(max_matches_per_event=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="finite"):
        WatcherLimits(shutdown_timeout_seconds=-1.0)

    monkeypatch.chdir(temp_workspace)
    cfg = resolve_config()
    cfg.config.flag_format = "NO_BRACES"
    with pytest.raises(ValueError, match="placeholder"):
        compile_flag_extractor(cfg, DEFAULT_PATTERN)
    cfg.config.flag_format = "{}"
    with pytest.raises(ValueError, match="prefix"):
        compile_flag_extractor(cfg, DEFAULT_PATTERN)

    # Oversized matched flag skipped
    cfg.config.flag_format = "CTF{}"
    _, ext_len = compile_flag_extractor(cfg, DEFAULT_PATTERN, limits=WatcherLimits(max_flag_chars=10))
    matched, _ = ext_len("CTF{way_too_long_flag} CTF{ok}")
    assert matched == ["CTF{ok}"]

    # Non-POSIX fallback path coverage + start_watch_daemon invalid directory
    from ctfshitcli.watch_daemon import start_watch_daemon

    mock_api = MagicMock()
    mock_api.submit_flag = AsyncMock(return_value={"success": True, "data": {"status": "correct", "message": "OK"}})
    await start_watch_daemon(temp_workspace / "nonexistent_dir", mock_api, cfg)

    chal_dir = add_challenge("web/nonposix", challenge_id=60, points=100, workspace_root=temp_workspace)["root"]
    flag_file = chal_dir / "flag.txt"
    flag_file.write_text("CTF{fallback}", encoding="utf-8")

    with monkeypatch.context() as mp:
        mp.setattr("ctfshitcli.watch_daemon.supports_dir_fd", lambda: False)
        handler = _make_handler(temp_workspace, mock_api.submit_flag)
        handler.on_created(FileCreatedEvent(str(flag_file)))
        await handler.wait_idle(timeout=2.0)
        assert mock_api.submit_flag.await_count == 1
        await handler.shutdown()

    # Pending event queue saturation drops excess events cleanly
    handler2 = _make_handler(
        temp_workspace,
        mock_api.submit_flag,
        limits=WatcherLimits(max_pending_events=1, max_pending_submissions=1, debounce_seconds=0.5),
    )
    c_a = add_challenge("web/sat1", challenge_id=61, points=100, workspace_root=temp_workspace)["root"]
    c_b = add_challenge("web/sat2", challenge_id=62, points=100, workspace_root=temp_workspace)["root"]
    (c_a / "flag.txt").write_text("CTF{1}", encoding="utf-8")
    (c_b / "flag.txt").write_text("CTF{2}", encoding="utf-8")
    handler2.on_created(FileCreatedEvent(str(c_a / "flag.txt")))
    handler2.on_created(FileCreatedEvent(str(c_b / "flag.txt")))
    await handler2.shutdown()

    # Unicode \u0130 prefix indexing & intra-workspace symlink directory rejection
    cfg.config.flag_format = "CTF{}"
    _, ext_uni = compile_flag_extractor(cfg, DEFAULT_PATTERN)
    matched_uni, _ = ext_uni("\u0130 prefix CTF{after_dotless_i}")
    assert matched_uni == ["CTF{after_dotless_i}"]

    if os.name == "posix":
        real_chal = add_challenge("web/real_sym", challenge_id=63, points=100, workspace_root=temp_workspace)["root"]
        (real_chal / "flag.txt").write_text("CTF{via_symlink_dir}", encoding="utf-8")
        sym_dir = temp_workspace / "web" / "sym_chal_dir"
        sym_dir.symlink_to(real_chal)
        mock_sym_api = AsyncMock(return_value={"success": True, "data": {"status": "correct", "message": "OK"}})
        handler_sym = _make_handler(temp_workspace, mock_sym_api)
        handler_sym.on_created(FileCreatedEvent(str(sym_dir / "flag.txt")))
        await handler_sym.wait_idle(timeout=2.0)
        assert mock_sym_api.await_count == 0
        await handler_sym.shutdown()


@pytest.mark.unit
async def test_watcher_builtin_scanner_linear_on_incomplete_and_pre_post_and_lock_timeout(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time as _time

    monkeypatch.chdir(temp_workspace)
    cfg = resolve_config()

    # 1. Incomplete repeated prefixes must scan in linear time (4903186861)
    _, ext_default = compile_flag_extractor(cfg, DEFAULT_PATTERN)
    incomplete = "flag{" * 6_000  # ~30 KiB without closing brace
    t0 = _time.monotonic()
    res_inc, trunc_inc = ext_default(incomplete)
    elapsed = _time.monotonic() - t0
    assert res_inc == []
    assert trunc_inc is False
    assert elapsed < 0.2

    # 2. Queued item whose .challenge.json ID changes before dispatch must NOT send POST (4903186862)
    c_pre = add_challenge("web/precheck", challenge_id=70, points=100, workspace_root=temp_workspace)["root"]
    (c_pre / "flag.txt").write_text("flag{precheck}", encoding="utf-8")
    mock_pre = AsyncMock(return_value={"success": True, "data": {"status": "correct", "message": "OK"}})
    handler_pre = _make_handler(temp_workspace, mock_pre)
    # Simulate metadata ID swap before _execute_submission runs
    (c_pre / ".challenge.json").write_text(json.dumps({"id": 999, "name": "Other", "solved": False}), encoding="utf-8")
    state_pre = await handler_pre._execute_submission(
        flag_path=c_pre / "flag.txt",
        flag="flag{precheck}",
        challenge_id=70,
        challenge_name="precheck",
        category="web",
        points=100,
        dedup_key=(handler_pre.event_identity, 70, "d"),
        file_signature=None,
        observed_at=100.0,
    )
    assert state_pre == WatcherSubmissionState.CANCELLED_BEFORE_SUBMISSION
    assert mock_pre.await_count == 0

    # 3. Direct locked expected_challenge_id mismatch skips both metadata and history writes (4903186866)
    from ctfshitcli.submission_history import log_attempt
    from ctfshitcli.workspace_manager import update_challenge_meta

    with pytest.raises(ValueError, match="identity mismatch"):
        update_challenge_meta(c_pre, expected_challenge_id=70, solved=True)
    assert log_attempt(c_pre, 70, "precheck", "flag{x}", "correct", "OK", expected_challenge_id=70) is False
    assert json.loads((c_pre / ".challenge.json").read_text(encoding="utf-8"))["solved"] is False
    assert load_attempts_result(c_pre).status == "missing"

    # 4. Contested directory lock keeps event loop responsive and times out cleanly (4903186871)
    if os.name == "posix":
        import fcntl

        c_lock = add_challenge("web/locked", challenge_id=71, points=100, workspace_root=temp_workspace)["root"]
        (c_lock / "flag.txt").write_text("flag{locked}", encoding="utf-8")
        mock_lock_api = AsyncMock(return_value={"success": True, "data": {"status": "correct", "message": "OK"}})
        handler_lock = _make_handler(
            temp_workspace,
            mock_lock_api,
            limits=WatcherLimits(debounce_seconds=0.0, shutdown_timeout_seconds=0.15),
        )

        dir_fd = os.open(c_lock, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(dir_fd, fcntl.LOCK_EX)
        loop_ticked = False
        try:
            async def _ticker() -> None:
                nonlocal loop_ticked
                await asyncio.sleep(0.02)
                loop_ticked = True

            t_tick = asyncio.create_task(_ticker())
            try:
                state_lock = await handler_lock._submit_async(c_lock / "flag.txt", "flag{locked}")
                assert loop_ticked is True
                assert state_lock == WatcherSubmissionState.LOCAL_PERSISTENCE_FAILURE
                assert mock_lock_api.await_count == 1
            finally:
                if not t_tick.done():
                    t_tick.cancel()
                    try:
                        await t_tick
                    except asyncio.CancelledError:
                        pass
                else:
                    await t_tick
        finally:
            fcntl.flock(dir_fd, fcntl.LOCK_UN)
            os.close(dir_fd)


def test_coderabbit_review2_watcher_regressions(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Focused regressions for CodeRabbit Review #2 findings:
      - 4903462316 / 4903462320: U+2028 preservation & default empty-payload parity
      - 4903462333 / 4903462310: Float challenge IDs rejected in locked persistence guards
      - 4903462307: Contested flock deadline checked before retrying after sleep
      - 4903462325: Key remains ineligible while persistence finalization is active
      - 4903462330: Stalled persistence worker does not hold asyncio.run past shutdown budget
    """
    from ctfshitcli.config_manager import ConfigManager, CTFdConfig
    from ctfshitcli.security import directory_write_lock
    from ctfshitcli.submission_history import load_attempts_result, log_attempt
    from ctfshitcli.watch_daemon import compile_flag_extractor
    from ctfshitcli.workspace_manager import add_challenge, update_challenge_meta

    monkeypatch.chdir(temp_workspace)

    # 1. Scanner U+2028 & empty-payload parity (4903462316 / 4903462320)
    cfg_default = ConfigManager(CTFdConfig(ctf_url="https://ctf.example", ctf_token="t"))
    _, extract_default = compile_flag_extractor(cfg_default)
    assert extract_default("CTF{a\u2028b}")[0] == ["CTF{a\u2028b}"]
    assert extract_default("flag{}")[0] == ["flag{}"]
    assert extract_default("CTF{a\nb}")[0] == []

    cfg_prefix = ConfigManager(CTFdConfig(ctf_url="https://ctf.example", ctf_token="t", flag_format="CTF{}"))
    _, extract_prefix = compile_flag_extractor(cfg_prefix)
    assert extract_prefix("CTF{a\u2028b}")[0] == ["CTF{a\u2028b}"]
    assert extract_prefix("CTF{}")[0] == []
    assert extract_prefix("CTF{a\rb}")[0] == []

    # 2. Float ID 70.0 rejected by locked metadata & history guards (4903462333 / 4903462310)
    c_float = add_challenge("web/float_id", challenge_id=70, points=100, workspace_root=temp_workspace)["root"]
    meta_file = c_float / ".challenge.json"
    meta_obj = json.loads(meta_file.read_text(encoding="utf-8"))
    meta_obj["id"] = 70.0
    meta_file.write_text(json.dumps(meta_obj), encoding="utf-8")

    with pytest.raises(ValueError, match="identity mismatch"):
        update_challenge_meta(c_float, expected_challenge_id=70, solved=True)
    assert log_attempt(c_float, 70, "float_id", "flag{x}", "correct", "OK", expected_challenge_id=70) is False
    assert json.loads(meta_file.read_text(encoding="utf-8"))["solved"] is False
    assert load_attempts_result(c_float).status == "missing"

    # 3. Contested flock deadline checked before retrying after sleep overshoot (4903462307)
    if os.name == "posix":
        import fcntl

        lock_dir = add_challenge("web/flock_deadline", challenge_id=72, points=100, workspace_root=temp_workspace)["root"]
        with directory_write_lock(lock_dir, timeout=0.0):
            pass

        dir_fd = os.open(lock_dir, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(dir_fd, fcntl.LOCK_EX)
        orig_sleep = time.sleep

        def _overshoot_sleep(_sec: float) -> None:
            orig_sleep(0.03)
            fcntl.flock(dir_fd, fcntl.LOCK_UN)

        with monkeypatch.context() as mp:
            try:
                mp.setattr("ctfshitcli.security.time.sleep", _overshoot_sleep)
                with pytest.raises(TimeoutError, match="directory flock"):
                    with directory_write_lock(lock_dir, timeout=0.01):
                        pass
            finally:
                try:
                    fcntl.flock(dir_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(dir_fd)

    # 4. Rate-limit finalization keeps key ineligible until history write finishes (4903462325)
    c_rl = add_challenge("web/rl_finalize", challenge_id=73, points=100, workspace_root=temp_workspace)["root"]
    (c_rl / "flag.txt").write_text("flag{rl}", encoding="utf-8")
    hist_entered = threading.Event()
    hist_release = threading.Event()
    now_val = [100.0]

    def _blocking_log_attempt(**_kwargs: Any) -> bool:
        hist_entered.set()
        hist_release.wait(timeout=2.0)
        return True

    with monkeypatch.context() as mp:
        async def _run_finalizing_test() -> None:
            mock_rl = AsyncMock(
                return_value={
                    "success": True,
                    "data": {"status": "ratelimited", "message": "Slow down (1s)"},
                }
            )
            handler = _make_handler(
                temp_workspace,
                mock_rl,
                limits=WatcherLimits(
                    debounce_seconds=0.0,
                    shutdown_timeout_seconds=1.0,
                    default_ratelimit_cooldown_seconds=0.5,
                ),
                clock=lambda: now_val[0],
            )
            mp.setattr("ctfshitcli.watch_daemon.log_attempt", _blocking_log_attempt)

            task_a = asyncio.create_task(
                handler._submit_async(c_rl / "flag.txt", "flag{rl}", file_signature=(1, 1, 1, 1, 8), observed_at=100.0)
            )
            try:
                wait_deadline = time.monotonic() + 2.0
                while not hist_entered.is_set():
                    if task_a.done():
                        await task_a
                        pytest.fail("log_attempt never started before task_a completed")
                    if time.monotonic() >= wait_deadline:
                        pytest.fail("Timed out waiting for log_attempt to start")
                    await asyncio.sleep(0.005)

                # Even if cooldown has elapsed while attempt A is still finalizing local history,
                # edit B with a new signature must NOT be admitted yet.
                now_val[0] = 102.0
                state_during = await handler._submit_async(
                    c_rl / "flag.txt", "flag{rl}", file_signature=(1, 1, 2, 2, 9), observed_at=102.0
                )
                assert state_during is None
                entry_mid = handler.get_dedup_state(73, "flag{rl}")
                assert entry_mid is not None and entry_mid.finalizing is True
            finally:
                hist_release.set()
            state_a = await task_a
            assert state_a == WatcherSubmissionState.DEFINITE_TRANSIENT_REJECTION
            entry_done = handler.get_dedup_state(73, "flag{rl}")
            assert entry_done is not None and entry_done.finalizing is False
            assert mock_rl.await_count == 1
            await handler.shutdown(timeout=0.5)

        asyncio.run(_run_finalizing_test())

    # 5. Stalled persistence worker does not keep asyncio.run open past shutdown budget (4903462330)
    c_stall = add_challenge("web/stall_io", challenge_id=74, points=100, workspace_root=temp_workspace)["root"]
    (c_stall / "flag.txt").write_text("flag{stall}", encoding="utf-8")
    stall_entered = threading.Event()
    stall_completed = threading.Event()
    stall_release = threading.Event()

    def _stalled_update(*_args: Any, **_kwargs: Any) -> bool:
        stall_entered.set()
        stall_release.wait(timeout=2.0)
        stall_completed.set()
        return True

    async def _run_stalled_persistence(mp: pytest.MonkeyPatch) -> WatcherSubmissionState:
        mock_ok = AsyncMock(return_value={"success": True, "data": {"status": "correct", "message": "OK"}})
        handler = _make_handler(
            temp_workspace,
            mock_ok,
            limits=WatcherLimits(debounce_seconds=0.0, shutdown_timeout_seconds=0.05),
        )
        mp.setattr("ctfshitcli.watch_daemon.update_challenge_meta", _stalled_update)
        state = await handler._submit_async(c_stall / "flag.txt", "flag{stall}")
        await handler.shutdown(timeout=0.05)
        assert mock_ok.await_count == 1
        assert stall_entered.is_set()
        assert not stall_completed.is_set()
        return state  # type: ignore[return-value]

    with monkeypatch.context() as mp:
        try:
            t0 = time.monotonic()
            res_state = asyncio.run(_run_stalled_persistence(mp))
            elapsed = time.monotonic() - t0
            assert res_state == WatcherSubmissionState.LOCAL_PERSISTENCE_FAILURE
            assert elapsed < 0.25
        finally:
            stall_release.set()


@pytest.mark.unit
async def test_watcher_blocking_read_stays_off_event_loop_and_bounded(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Major PR #9 finding (4905335739): Stalled regular-file read must not block the
    event loop, must honor shutdown timeout, reject late results, and bound workers.
    """
    c_block = add_challenge("web/block_read", challenge_id=81, points=100, workspace_root=temp_workspace)["root"]
    flag_block = c_block / "flag.txt"
    flag_block.write_text("flag{late_result}", encoding="utf-8")

    c_fast = add_challenge("web/fast_read", challenge_id=82, points=100, workspace_root=temp_workspace)["root"]
    flag_fast = c_fast / "flag.txt"
    flag_fast.write_text("flag{fast_ok}", encoding="utf-8")

    read_entered = threading.Event()
    read_completed = threading.Event()
    read_release = threading.Event()

    from ctfshitcli import watch_daemon

    orig_read = watch_daemon._read_bounded_flag_file

    def _blocking_read(path: Path, **kwargs: Any) -> Any:
        if path == flag_block:
            read_entered.set()
            read_release.wait(timeout=2.0)
            read_completed.set()
        return orig_read(path, **kwargs)

    submit_mock = AsyncMock(
        return_value={"success": True, "data": {"status": "correct", "message": "OK"}}
    )

    with monkeypatch.context() as mp:
        mp.chdir(temp_workspace)
        mp.setattr("ctfshitcli.watch_daemon._read_bounded_flag_file", _blocking_read)
        handler = _make_handler(
            temp_workspace,
            submit_mock,
            limits=WatcherLimits(
                debounce_seconds=0.0,
                shutdown_timeout_seconds=0.08,
                max_in_flight_submissions=1,
            ),
        )
        try:
            # 1. Trigger stalled read on flag_block
            handler.on_modified(FileModifiedEvent(str(flag_block)))
            deadline = time.monotonic() + 2.0
            while not read_entered.is_set() and time.monotonic() < deadline:
                await asyncio.sleep(0.005)
            assert read_entered.is_set()
            assert not read_completed.is_set()

            # 2. Event loop remains responsive and processes fast file while block is stalled
            loop_tick_done = False

            async def _ping() -> None:
                nonlocal loop_tick_done
                await asyncio.sleep(0.01)
                loop_tick_done = True

            ping_task = asyncio.create_task(_ping())
            handler.on_modified(FileModifiedEvent(str(flag_fast)))
            await asyncio.wait_for(ping_task, timeout=0.5)
            assert loop_tick_done is True

            sub_deadline = time.monotonic() + 2.0
            while submit_mock.await_count < 1 and time.monotonic() < sub_deadline:
                await asyncio.sleep(0.01)
            assert submit_mock.await_count == 1
            assert not read_completed.is_set()

            # 3. Shutdown returns within budget while read is still stalled
            t0 = time.monotonic()
            await handler.shutdown(timeout=0.06)
            elapsed = time.monotonic() - t0
            assert elapsed < 0.35
            assert not read_completed.is_set()

            # 4. Releasing stalled worker does NOT schedule a late submission
            read_release.set()
            await asyncio.sleep(0.03)
            assert read_completed.is_set()
            assert submit_mock.await_count == 1
        finally:
            read_release.set()


@pytest.mark.unit
async def test_watcher_read_worker_capacity_bounded_and_pre_post_off_loop(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bounded read worker pool rejects overflow after timeouts and pre-POST metadata check is off-loop."""
    c1 = add_challenge("web/cap1", challenge_id=83, points=100, workspace_root=temp_workspace)["root"]
    (c1 / "flag.txt").write_text("flag{cap1}", encoding="utf-8")

    entered_count = 0
    entered_events = [threading.Event(), threading.Event()]
    exited_events = [threading.Event(), threading.Event()]
    release_all = threading.Event()
    count_lock = threading.Lock()

    pre_post_entered = threading.Event()
    pre_post_release = threading.Event()
    pre_post_threads: list[int] = []

    def _stalled_meta(slot_idx: int = 0, *_args: Any, **_kwargs: Any) -> Any:
        nonlocal entered_count
        with count_lock:
            entered_count += 1
        if slot_idx < len(entered_events):
            entered_events[slot_idx].set()
        try:
            release_all.wait(timeout=5.0)
            return {"id": 83, "name": "cap1", "category": "web", "points": 100}
        finally:
            if slot_idx < len(exited_events):
                exited_events[slot_idx].set()

    submit_mock = AsyncMock(
        return_value={"success": True, "data": {"status": "correct", "message": "OK"}}
    )

    with monkeypatch.context() as mp:
        mp.chdir(temp_workspace)
        mp.setattr("ctfshitcli.watch_daemon._read_challenge_metadata", _stalled_meta)
        handler = _make_handler(
            temp_workspace,
            submit_mock,
            limits=WatcherLimits(
                debounce_seconds=0.0,
                shutdown_timeout_seconds=2.0,
                max_in_flight_submissions=1,  # max_read_workers == 2
            ),
        )
        t1: asyncio.Task[Any] | None = None
        t2: asyncio.Task[Any] | None = None
        submit_task: asyncio.Task[Any] | None = None
        try:
            # Phase 1: Fill both read worker slots concurrently and confirm both enter before timing out
            t1 = asyncio.create_task(handler._run_bounded_read(_stalled_meta, 0, timeout=0.2))
            t2 = asyncio.create_task(handler._run_bounded_read(_stalled_meta, 1, timeout=0.2))

            entry_deadline = time.monotonic() + 2.0
            while not (entered_events[0].is_set() and entered_events[1].is_set()):
                if time.monotonic() >= entry_deadline:
                    pytest.fail("Timed out waiting for both stalled read workers to enter")
                await asyncio.sleep(0.005)
            assert entered_count == 2

            with pytest.raises(TimeoutError):
                await t1
            with pytest.raises(TimeoutError):
                await t2
            assert entered_count == 2
            assert len(handler._read_threads) == 2

            # 3rd concurrent request fails immediately due to bounded capacity (no 3rd thread spawned)
            with pytest.raises(TimeoutError, match="capacity reached"):
                await handler._run_bounded_read(_stalled_meta, 2, timeout=0.05)
            assert entered_count == 2

            # Releasing stalled workers restores capacity (verified via exit events + thread-pool drain)
            release_all.set()
            release_deadline = time.monotonic() + 2.0
            while not (
                exited_events[0].is_set()
                and exited_events[1].is_set()
                and len(handler._read_threads) == 0
            ):
                if time.monotonic() >= release_deadline:
                    pytest.fail("Timed out waiting for stalled read workers to exit and release capacity")
                await asyncio.sleep(0.005)

            # Phase 2: Pre-POST metadata check inside _execute_submission runs off-loop and normal persistence succeeds
            loop_thread_id = threading.get_ident()

            def _pre_post_meta(*_a: Any, **_kw: Any) -> dict[str, Any]:
                pre_post_threads.append(threading.get_ident())
                pre_post_entered.set()
                pre_post_release.wait(timeout=2.0)
                return {"id": 83, "name": "cap1", "category": "web", "points": 100}

            mp.setattr("ctfshitcli.watch_daemon._read_challenge_metadata", _pre_post_meta)

            submit_task = asyncio.create_task(handler._submit_async(c1 / "flag.txt", "flag{cap1}"))
            pre_deadline = time.monotonic() + 2.0
            while not pre_post_entered.is_set():
                if submit_task.done():
                    await submit_task
                    pytest.fail("Submission finished before pre-POST metadata check entered worker thread")
                if time.monotonic() >= pre_deadline:
                    pytest.fail("Timed out waiting for pre-POST metadata check to enter worker thread")
                await asyncio.sleep(0.005)

            loop_ticked = False

            async def _ticker() -> None:
                nonlocal loop_ticked
                await asyncio.sleep(0.01)
                loop_ticked = True

            await asyncio.wait_for(_ticker(), timeout=0.5)
            assert loop_ticked is True

            pre_post_release.set()
            state = await submit_task
            assert pre_post_threads and all(tid != loop_thread_id for tid in pre_post_threads)
            assert state == WatcherSubmissionState.CONFIRMED_CORRECT
            assert submit_mock.await_count == 1
            meta_after = json.loads((c1 / ".challenge.json").read_text(encoding="utf-8"))
            assert meta_after["solved"] is True
            assert meta_after["flag"] == "flag{cap1}"
            assert load_attempts_result(c1).status == "ok"
        finally:
            release_all.set()
            pre_post_release.set()
            for pending in (t1, t2, submit_task):
                if pending is not None and not pending.done():
                    pending.cancel()
                if pending is not None:
                    try:
                        await pending
                    except (asyncio.CancelledError, TimeoutError, Exception):
                        pass
            await handler.shutdown(timeout=1.0)


@pytest.mark.unit
async def test_watcher_deferred_edit_during_finalization_and_line_boundaries(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    4905335736: Genuine edit arriving after cooldown while history write is finalizing is
    retained and re-evaluated once finalization completes without overlapping POSTs.
    4905335734 / 4903462316: Bare CR splits flags like LF/CRLF while U+2028 is preserved.
    """
    # 1. Line boundary matrix
    monkeypatch.chdir(temp_workspace)
    cfg_default = _make_handler(temp_workspace, MagicMock())
    assert cfg_default._extract_flags("flag{one\ntwo}")[0] == []
    assert cfg_default._extract_flags("flag{one\r\ntwo}")[0] == []
    assert cfg_default._extract_flags("flag{one\rtwo}")[0] == []
    assert cfg_default._extract_flags("flag{one\u2028two}")[0] == ["flag{one\u2028two}"]
    assert cfg_default._extract_flags("flag{}")[0] == ["flag{}"]

    ws_pref = temp_workspace / "pref_ws"
    ws_pref.mkdir()
    (ws_pref / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": "https://ctf.example.invalid", "ctf_token": "ctfd_tok", "flag_format": "CSL{}"}),
        encoding="utf-8",
    )
    from ctfshitcli.config_manager import load_from_workspace

    pref_handler = FlagFileHandler(
        loop=asyncio.get_running_loop(),
        api_client=MagicMock(),
        config=load_from_workspace(ws_pref / ".ctf_config.json"),
    )
    assert pref_handler._extract_flags("CSL{one\rtwo}")[0] == []
    assert pref_handler._extract_flags("CSL{one\ntwo}")[0] == []
    assert pref_handler._extract_flags("CSL{one\u2028two}")[0] == ["CSL{one\u2028two}"]
    assert pref_handler._extract_flags("CSL{}")[0] == []

    # 2. Coalesced deferred edit during finalization
    c_fin = add_challenge("web/fin_coalesce", challenge_id=84, points=100, workspace_root=temp_workspace)["root"]
    flag_file = c_fin / "flag.txt"
    flag_file.write_text("flag{coalesce}", encoding="utf-8")

    now_val = [100.0]
    hist_entered = threading.Event()
    hist_release = threading.Event()
    call_num = [0]

    async def _submit_rl(_cid: int, _flag: str) -> dict[str, Any]:
        call_num[0] += 1
        if call_num[0] == 1:
            return {"success": True, "data": {"status": "ratelimited", "message": "Slow down"}}
        return {"success": True, "data": {"status": "correct", "message": "OK"}}

    def _blocking_log(*_args: Any, **_kwargs: Any) -> bool:
        if call_num[0] == 1:
            hist_entered.set()
            hist_release.wait(timeout=2.0)
        return True

    submit_mock = AsyncMock(side_effect=_submit_rl)

    with monkeypatch.context() as mp:
        mp.setattr("ctfshitcli.watch_daemon.log_attempt", _blocking_log)
        handler = _make_handler(
            temp_workspace,
            submit_mock,
            limits=WatcherLimits(
                debounce_seconds=0.0,
                shutdown_timeout_seconds=1.0,
                default_ratelimit_cooldown_seconds=0.5,
            ),
            clock=lambda: now_val[0],
        )
        try:
            handler.on_modified(FileModifiedEvent(str(flag_file)))
            deadline = time.monotonic() + 2.0
            while not hist_entered.is_set() and time.monotonic() < deadline:
                await asyncio.sleep(0.005)
            assert hist_entered.is_set()

            # Advance clock past cooldown and trigger a genuine file edit while still finalizing
            now_val[0] = 105.0
            flag_file.write_text("flag{coalesce} ", encoding="utf-8")
            handler.on_modified(FileModifiedEvent(str(flag_file)))
            await asyncio.sleep(0.03)
            # Must NOT have overlapped POST while finalizing
            assert submit_mock.await_count == 1

            # Release history write; deferred observation should trigger second POST automatically
            hist_release.set()
            await handler.wait_idle(timeout=2.0)
            assert submit_mock.await_count == 2
            entry = handler.get_dedup_state(84, "flag{coalesce}")
            assert entry is not None and entry.state == WatcherSubmissionState.CONFIRMED_CORRECT
        finally:
            hist_release.set()
            await handler.shutdown(timeout=0.5)


@pytest.mark.unit
async def test_watcher_bounded_read_cancellation_distinct_from_timeout(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """External cancellation of `_run_bounded_read` propagates `CancelledError` without losing capacity."""
    read_entered = threading.Event()
    read_release = threading.Event()

    def _blocked_read() -> str:
        read_entered.set()
        read_release.wait(timeout=2.0)
        return "ok"

    with monkeypatch.context() as mp:
        mp.chdir(temp_workspace)
        handler = _make_handler(
            temp_workspace,
            AsyncMock(),
            limits=WatcherLimits(
                debounce_seconds=0.0,
                shutdown_timeout_seconds=0.5,
                max_in_flight_submissions=1,
            ),
        )
        task = asyncio.create_task(handler._run_bounded_read(_blocked_read, timeout=0.5))
        try:
            deadline = time.monotonic() + 2.0
            while not read_entered.is_set() and time.monotonic() < deadline:
                await asyncio.sleep(0.005)
            assert read_entered.is_set()

            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

            # Unblock worker thread and verify capacity is cleanly recovered
            read_release.set()
            await asyncio.sleep(0.03)
            res = await handler._run_bounded_read(lambda: "recovered", timeout=0.5)
            assert res == "recovered"
        finally:
            read_release.set()
            await handler.shutdown(timeout=0.5)


@pytest.mark.unit
async def test_watcher_keeps_healthy_paths_queued_while_timed_out_read_threads_occupy_pool(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR #10 CodeRabbit 4905761059: Timed-out read threads keep healthy paths queued until capacity frees."""
    c_slow1 = add_challenge("web/slow1", challenge_id=85, points=100, workspace_root=temp_workspace)["root"]
    c_slow2 = add_challenge("web/slow2", challenge_id=86, points=100, workspace_root=temp_workspace)["root"]
    c_healthy = add_challenge("web/healthy", challenge_id=87, points=100, workspace_root=temp_workspace)["root"]

    f_slow1 = c_slow1 / "flag.txt"
    f_slow2 = c_slow2 / "flag.txt"
    f_healthy = c_healthy / "flag.txt"
    f_slow1.write_text("flag{s1}", encoding="utf-8")
    f_slow2.write_text("flag{s2}", encoding="utf-8")
    f_healthy.write_text("flag{healthy_ok}", encoding="utf-8")

    entered_slow = 0
    slow_lock = threading.Lock()
    release_slow = threading.Event()

    from ctfshitcli import watch_daemon

    orig_read = watch_daemon._read_bounded_flag_file

    def _slow_read(path: Path, **kwargs: Any) -> Any:
        nonlocal entered_slow
        if path in (f_slow1, f_slow2):
            with slow_lock:
                entered_slow += 1
            release_slow.wait(timeout=2.0)
        return orig_read(path, **kwargs)

    submit_mock = AsyncMock(
        return_value={"success": True, "data": {"status": "correct", "message": "OK"}}
    )

    with monkeypatch.context() as mp:
        mp.chdir(temp_workspace)
        mp.setattr("ctfshitcli.watch_daemon._read_bounded_flag_file", _slow_read)
        mp.setattr("ctfshitcli.watch_daemon.update_challenge_meta", lambda *_a, **_kw: True)
        mp.setattr("ctfshitcli.watch_daemon.log_attempt", lambda *_a, **_kw: True)
        handler = _make_handler(
            temp_workspace,
            submit_mock,
            limits=WatcherLimits(
                debounce_seconds=0.0,
                shutdown_timeout_seconds=0.15,
                max_in_flight_submissions=1,  # max_read_workers == 2
            ),
        )
        try:
            handler.on_modified(FileModifiedEvent(str(f_slow1)))
            handler.on_modified(FileModifiedEvent(str(f_slow2)))
            deadline = time.monotonic() + 2.0
            while entered_slow < 2 and time.monotonic() < deadline:
                await asyncio.sleep(0.005)
            assert entered_slow == 2

            # Wait for both ingest tasks to time out while threads remain blocked
            ingest_deadline = time.monotonic() + 2.0
            while len(handler._ingest_tasks) > 0 and time.monotonic() < ingest_deadline:
                await asyncio.sleep(0.01)
            assert len(handler._ingest_tasks) == 0
            assert len(handler._read_threads) == 2

            # Healthy event arrives while pool is occupied by timed-out threads: must stay queued, not fail
            handler.on_modified(FileModifiedEvent(str(f_healthy)))
            await asyncio.sleep(0.04)
            assert submit_mock.await_count == 0
            assert str(f_healthy) in handler._pending_paths

            # Release blocked threads -> healthy path is immediately admitted and submitted
            release_slow.set()
            await handler.wait_idle(timeout=2.0)
            assert submit_mock.await_count >= 1
            entry_h = handler.get_dedup_state(87, "flag{healthy_ok}")
            assert entry_h is not None and entry_h.state == WatcherSubmissionState.CONFIRMED_CORRECT
        finally:
            release_slow.set()
            await handler.shutdown(timeout=0.5)


@pytest.mark.unit
@pytest.mark.parametrize("origin", [None, "https://other.example.invalid", "matching"])
async def test_watcher_rejects_restored_ids_even_for_the_matching_event(
    temp_workspace: Path, monkeypatch: pytest.MonkeyPatch, origin: str | None
) -> None:
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    monkeypatch.chdir(temp_workspace)
    challenge = add_challenge("web/fixture", challenge_id=12, workspace_root=temp_workspace)["root"]
    metadata = challenge / ".challenge.json"
    original = json.loads(metadata.read_text(encoding="utf-8"))
    original[PORTABLE_EVENT_ORIGIN_KEY] = resolve_config().ctf_url if origin == "matching" else origin
    metadata.write_text(json.dumps(original), encoding="utf-8")
    client = AsyncMock()
    handler = _make_handler(temp_workspace, client)

    state = await handler._execute_submission(
        flag_path=challenge / "flag.txt",
        flag="fixture",
        challenge_id=12,
        challenge_name="fixture",
        category="web",
        points=100,
        dedup_key=(handler.event_identity, 12, "fixture"),
        file_signature=None,
        observed_at=100.0,
    )
    assert state == WatcherSubmissionState.CANCELLED_BEFORE_SUBMISSION
    assert await handler._submit_async(challenge / "flag.txt", "fixture") is None
    client.assert_not_awaited()
    assert json.loads(metadata.read_text(encoding="utf-8")) == original


@pytest.mark.unit
@pytest.mark.parametrize("include_setting", ["", "DISCORD_INCLUDE_FLAG=true\n"])
async def test_watch_start_honors_workspace_opt_out_with_selected_environment(
    temp_workspace: Path, monkeypatch: pytest.MonkeyPatch, include_setting: str
) -> None:
    from ctfshitcli import watch_daemon
    from ctfshitcli.config_manager import load_from_env

    workspace_config = temp_workspace / ".ctf_config.json"
    config = json.loads(workspace_config.read_text(encoding="utf-8"))
    config["discord_include_flag"] = False
    workspace_config.write_text(json.dumps(config), encoding="utf-8")
    original = workspace_config.read_bytes()
    env_file = temp_workspace / "selected.env"
    env_file.write_text(
        f"CTF_URL={config['ctf_url']}\nCTF_TOKEN=ctfd_fixture_only\n{include_setting}", encoding="utf-8"
    )
    monkeypatch.delenv("DISCORD_INCLUDE_FLAG", raising=False)
    selected = load_from_env(env_file)
    assert selected.discord_include_flag is True
    observer = MagicMock()
    monkeypatch.setattr(watch_daemon, "Observer", lambda: observer)
    stop = asyncio.Event()
    stop.set()

    await watch_daemon.start_watch_daemon(
        temp_workspace, MagicMock(), selected, workspace_root=temp_workspace, stop_event=stop
    )

    handler = observer.schedule.call_args.args[0]
    assert handler.workspace_discord_opt_out is True
    assert selected.discord_include_flag is True
    assert workspace_config.read_bytes() == original


@pytest.mark.unit
async def test_watcher_checks_event_binding_under_local_write_locks(
    temp_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    monkeypatch.chdir(temp_workspace)
    challenge = add_challenge("web/fixture", challenge_id=12, workspace_root=temp_workspace)["root"]
    metadata = challenge / ".challenge.json"
    original = json.loads(metadata.read_text(encoding="utf-8"))
    replacement = {**original, PORTABLE_EVENT_ORIGIN_KEY: "https://other.example.invalid"}

    async def local_fixture(challenge_id: int, value: str) -> dict[str, Any]:
        metadata.write_text(json.dumps(replacement), encoding="utf-8")
        return {"success": True, "data": {"status": "correct", "message": "Synthetic response"}}

    client = AsyncMock(side_effect=local_fixture)
    handler = _make_handler(temp_workspace, client)
    await handler._execute_submission(
        flag_path=challenge / "flag.txt",
        flag="fixture",
        challenge_id=12,
        challenge_name="fixture",
        category="web",
        points=100,
        dedup_key=(handler.event_identity, 12, "fixture"),
        file_signature=None,
        observed_at=100.0,
    )
    client.assert_awaited_once()
    assert json.loads(metadata.read_text(encoding="utf-8")) == replacement
    assert load_attempts_result(challenge).status == "missing"


@pytest.mark.unit
@pytest.mark.parametrize("bound", [False, True])
async def test_watcher_rejects_unverified_event_before_queueing(
    temp_workspace: Path, monkeypatch: pytest.MonkeyPatch, bound: bool,
) -> None:
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    monkeypatch.chdir(temp_workspace)
    challenge = add_challenge("web/fixture", challenge_id=12, workspace_root=temp_workspace)["root"]
    metadata = challenge / ".challenge.json"
    original = json.loads(metadata.read_text(encoding="utf-8"))
    original[PORTABLE_EVENT_ORIGIN_KEY] = resolve_config().ctf_url if bound else None
    metadata.write_text(json.dumps(original), encoding="utf-8")
    flag_file = challenge / "flag.txt"
    flag_file.write_text("flag{fixture}", encoding="utf-8")
    client = AsyncMock()
    handler = _make_handler(temp_workspace, client)

    handler._ingest_flag_file(flag_file, 100.0)

    assert not handler._pending_submissions
    assert not handler._dedup
    client.assert_not_awaited()
