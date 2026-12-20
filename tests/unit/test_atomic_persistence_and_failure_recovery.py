"""Red/green regression tests for T3.4 atomic persistence, permissions, and failure recovery."""

from __future__ import annotations

import asyncio
import errno
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from ctfshitcli.config_manager import resolve_config
from ctfshitcli.security import (
    directory_write_lock,
    read_safe_json_at_fd,
    read_safe_json_file,
    supports_dir_fd,
    write_regular_file_at_fd,
    write_secure_json_file,
    write_text_file_atomic,
    write_text_file_exclusive,
)
from ctfshitcli.submission_history import ATTEMPTS_FILENAME, load_attempts, log_attempt
from ctfshitcli.watch_daemon import FlagFileHandler
from ctfshitcli.workspace_manager import (
    CHALLENGE_META_FILENAME,
    add_challenge,
    update_challenge_meta,
)
from ctfshitcli.writeup_exporter import export_writeups


@pytest.mark.unit
def test_failed_temp_open_does_not_unlink_unowned_existing_temp_file(tmp_path: Path) -> None:
    target = tmp_path / "config.json"
    target.write_text('{"keep": 1}', encoding="utf-8")
    unowned_tmp = tmp_path / ".ctf-tmp-deadbeefdeadbeef.tmp"
    unowned_tmp.write_text("UNOWNED_DO_NOT_DELETE", encoding="utf-8")

    with patch("ctfshitcli.security.secrets.token_hex", return_value="deadbeefdeadbeef"):
        with pytest.raises(OSError):
            write_secure_json_file(target, {"keep": 2})

    assert unowned_tmp.exists()
    assert unowned_tmp.read_text(encoding="utf-8") == "UNOWNED_DO_NOT_DELETE"
    assert target.read_text(encoding="utf-8") == '{"keep": 1}'


@pytest.mark.unit
def test_atomic_text_and_fd_replace_preserve_restrictive_existing_mode(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX file mode test")

    target_path = tmp_path / "restricted_path.json"
    target_path.write_text('{"v": 1}', encoding="utf-8")
    os.chmod(target_path, 0o600)

    write_text_file_atomic(target_path, '{"v": 2}')
    assert stat.S_IMODE(target_path.stat().st_mode) == 0o600

    if supports_dir_fd():
        fd_target = tmp_path / "restricted_fd.json"
        fd_target.write_text('{"v": 1}', encoding="utf-8")
        os.chmod(fd_target, 0o640)
        dir_fd = os.open(tmp_path, os.O_RDONLY | getattr(os, "O_DIRECTORY"))
        try:
            write_regular_file_at_fd(dir_fd, "restricted_fd.json", '{"v": 2}', exclusive=False)
        finally:
            os.close(dir_fd)
        assert stat.S_IMODE(fd_target.stat().st_mode) == 0o640


@pytest.mark.unit
def test_exclusive_fd_write_leaves_no_partial_file_on_write_failure(tmp_path: Path) -> None:
    if not supports_dir_fd():
        pytest.skip("dir_fd not supported on this platform")

    dir_fd = os.open(tmp_path, os.O_RDONLY | getattr(os, "O_DIRECTORY"))
    try:
        with patch("os.fsync", side_effect=OSError("simulated fsync failure")):
            with pytest.raises(OSError, match="simulated fsync failure"):
                write_regular_file_at_fd(dir_fd, "challenge.txt", "hello world", exclusive=True)
    finally:
        os.close(dir_fd)

    assert not os.path.lexists(tmp_path / "challenge.txt")
    assert list(tmp_path.glob("*.tmp")) == []


@pytest.mark.unit
def test_log_attempt_preserves_corrupt_history_and_rejects_symlinks_and_hardlinks(tmp_path: Path) -> None:
    chal_dir = tmp_path / "chal"
    chal_dir.mkdir()

    # 1. Malformed JSON must NOT be silently wiped
    attempts_path = chal_dir / ATTEMPTS_FILENAME
    attempts_path.write_text("{corrupt_history", encoding="utf-8")
    ok_corrupt = log_attempt(chal_dir, 1, "chal", "flag{x}", "incorrect", "No")
    assert ok_corrupt is False
    assert attempts_path.read_text(encoding="utf-8") == "{corrupt_history"

    # 2. Non-list JSON must NOT be silently wiped
    attempts_path.write_text('{"unexpected": "object"}', encoding="utf-8")
    ok_nonlist = log_attempt(chal_dir, 1, "chal", "flag{x}", "incorrect", "No")
    assert ok_nonlist is False
    assert attempts_path.read_text(encoding="utf-8") == '{"unexpected": "object"}'

    # 3. Symlink target must be rejected
    outside = tmp_path / "outside.json"
    outside.write_text("[]", encoding="utf-8")
    attempts_path.unlink()
    try:
        attempts_path.symlink_to(outside)
    except OSError:
        pytest.skip("Symlink creation not permitted")
    ok_sym = log_attempt(chal_dir, 1, "chal", "flag{x}", "incorrect", "No")
    assert ok_sym is False
    assert outside.read_text(encoding="utf-8") == "[]"

    # 4. Hardlinked target must not be modified in place
    attempts_path.unlink()
    os.link(outside, attempts_path)
    ok_hl = log_attempt(chal_dir, 1, "chal", "flag{ok}", "correct", "Yes")
    assert ok_hl is True
    assert outside.read_text(encoding="utf-8") == "[]"
    assert attempts_path.stat().st_ino != outside.stat().st_ino
    assert len(load_attempts(chal_dir)) == 1
    if os.name == "posix":
        assert stat.S_IMODE(attempts_path.stat().st_mode) == 0o600


@pytest.mark.unit
def test_log_attempt_preserves_valid_history_on_replace_failure(tmp_path: Path) -> None:
    chal_dir = tmp_path / "chal"
    chal_dir.mkdir()
    assert log_attempt(chal_dir, 1, "chal", "flag{1}", "incorrect", "No") is True
    attempts_path = chal_dir / ATTEMPTS_FILENAME
    original_bytes = attempts_path.read_bytes()

    with patch("os.replace", side_effect=OSError("simulated replace failure")):
        ok = log_attempt(chal_dir, 1, "chal", "flag{2}", "correct", "Yes")

    assert ok is False
    assert attempts_path.read_bytes() == original_bytes
    assert list(chal_dir.glob("*.tmp")) == []


@pytest.mark.unit
def test_export_writeups_preserves_existing_file_on_write_failure_and_rejects_symlink(
    temp_workspace: Path,
    tmp_path: Path,
) -> None:
    c1 = add_challenge("web/sqli", challenge_id=1, workspace_root=temp_workspace)["root"]
    (c1 / "README.md").write_text("SQLi notes.", encoding="utf-8")
    update_challenge_meta(c1, solved=True, flag="flag{sqli}")

    out = temp_workspace / "writeups.md"
    out.write_text("# Existing Writeups\nKeep me safe.\n", encoding="utf-8")

    with patch("os.replace", side_effect=OSError("simulated disk full")):
        ok, count, stats = export_writeups(temp_workspace, out)
    assert (ok, count, stats) == (False, 0, {})
    assert out.read_text(encoding="utf-8") == "# Existing Writeups\nKeep me safe.\n"
    assert list(temp_workspace.glob("*.tmp")) == []

    # Symlink destination must be refused
    outside = tmp_path / "outside_writeup.md"
    outside.write_text("OUTSIDE_UNTOUCHED", encoding="utf-8")
    sym_out = temp_workspace / "sym_writeups.md"
    try:
        sym_out.symlink_to(outside)
    except OSError:
        pytest.skip("Symlink creation not permitted")

    ok_sym, count_sym, _ = export_writeups(temp_workspace, sym_out)
    assert (ok_sym, count_sym) == (False, 0)
    assert outside.read_text(encoding="utf-8") == "OUTSIDE_UNTOUCHED"


@pytest.mark.unit
async def test_watch_daemon_uses_atomic_meta_update_and_preserves_custom_fields(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal_dir = add_challenge("web/watch-safe", challenge_id=11, points=100, workspace_root=temp_workspace)["root"]
    update_challenge_meta(chal_dir, custom_tag="keep-me")
    flag_file = chal_dir / "flag.txt"
    flag_file.write_text("flag{watch_safe}", encoding="utf-8")

    monkeypatch.chdir(temp_workspace)
    cfg = resolve_config()
    mock_api = MagicMock()
    mock_api.submit_flag = AsyncMock(
        return_value={"success": True, "data": {"status": "correct", "message": "Correct"}}
    )

    handler = FlagFileHandler(loop=asyncio.get_running_loop(), api_client=mock_api, config=cfg)

    # Simulate failure on os.replace during metadata update: original .challenge.json must remain intact
    meta_path = chal_dir / CHALLENGE_META_FILENAME
    original_meta = meta_path.read_bytes()
    with patch("os.replace", side_effect=OSError("meta replace error")):
        await handler._submit_async(flag_file, "flag{watch_safe}")
    assert meta_path.read_bytes() == original_meta

    # Local persistence failure after confirmed remote acceptance must NOT auto-replay on the same handler
    handler_ok = FlagFileHandler(loop=asyncio.get_running_loop(), api_client=mock_api, config=cfg)
    await handler_ok._submit_async(flag_file, "flag{watch_safe}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["solved"] is True
    assert meta["flag"] == "flag{watch_safe}"
    assert meta["custom_tag"] == "keep-me"


@pytest.mark.unit
def test_failure_injection_across_serialization_write_flush_fchmod_and_fallback(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    target.write_text('{"initial": true}', encoding="utf-8")
    original_bytes = target.read_bytes()

    # 1. Serialization failure before touching disk
    with pytest.raises(TypeError):
        write_secure_json_file(target, {"bad": object()})
    assert target.read_bytes() == original_bytes
    assert list(tmp_path.glob("*.tmp")) == []

    # 2. fchmod failure during temp file creation cleans up temp file
    if hasattr(os, "fchmod"):
        with patch("os.fchmod", side_effect=OSError("fchmod denied")):
            with pytest.raises(OSError, match="fchmod denied"):
                write_text_file_atomic(target, '{"initial": false}')
        assert target.read_bytes() == original_bytes
        assert list(tmp_path.glob("*.tmp")) == []

    # 3. Partial write / flush failure via fdopen mock cleans up temp file and preserves target
    class _FailingHandle:
        def __init__(self, real_fd: int) -> None:
            self._fd = real_fd

        def __enter__(self) -> _FailingHandle:
            return self

        def __exit__(self, *args: object) -> None:
            os.close(self._fd)

        def write(self, data: bytes) -> int:
            return len(data) // 2

        def flush(self) -> None:
            raise OSError("flush failed mid-write")

        def fileno(self) -> int:
            return self._fd

    with patch("ctfshitcli.security.os.fdopen", side_effect=lambda fd, *a, **kw: _FailingHandle(fd)):
        with pytest.raises(OSError, match="flush failed mid-write"):
            write_text_file_atomic(target, '{"initial": false}')
    assert target.read_bytes() == original_bytes
    assert list(tmp_path.glob("*.tmp")) == []

    # 4. Non-POSIX fallback path (supports_dir_fd=False) for log_attempt and write_secure_json_file
    chal_dir = tmp_path / "fallback_chal"
    chal_dir.mkdir()
    with patch("ctfshitcli.submission_history.supports_dir_fd", return_value=False), patch(
        "ctfshitcli.security.supports_dir_fd", return_value=False
    ):
        assert log_attempt(chal_dir, 99, "fb", "flag{fb}", "correct", "OK") is True
        write_secure_json_file(target, {"fallback": True})
    assert json.loads(target.read_text(encoding="utf-8")) == {"fallback": True}
    assert len(load_attempts(chal_dir)) == 1


@pytest.mark.unit
def test_concurrent_rmw_with_directory_write_lock_preserves_all_updates(tmp_path: Path) -> None:
    ws = tmp_path / "ws_conc"
    ws.mkdir()
    (ws / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": "https://ctf.example.invalid", "ctf_token": "ctfd_conc"}),
        encoding="utf-8",
    )
    chal_dir = add_challenge("web/conc", challenge_id=88, points=100, workspace_root=ws)["root"]

    def _meta_worker(idx: int) -> None:
        fields: dict[str, Any] = {f"k_{idx}": idx}
        update_challenge_meta(chal_dir, **fields)

    def _history_worker(idx: int) -> bool:
        return log_attempt(chal_dir, 88, "conc", f"flag{{{idx}}}", "incorrect", f"msg-{idx}")

    with ThreadPoolExecutor(max_workers=6) as pool:
        meta_futs = [pool.submit(_meta_worker, i) for i in range(10)]
        hist_futs = [pool.submit(_history_worker, i) for i in range(10)]
        for f in meta_futs:
            f.result()
        results = [f.result() for f in hist_futs]

    assert all(results)
    meta = json.loads((chal_dir / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    for i in range(10):
        assert meta[f"k_{i}"] == i
    attempts = load_attempts(chal_dir)
    assert len(attempts) == 10
    assert {a["flag"] for a in attempts} == {f"flag{{{i}}}" for i in range(10)}
    assert list(chal_dir.glob("*.tmp")) == []
    assert list(chal_dir.glob("*.lock")) == []


@pytest.mark.unit
def test_exclusive_write_link_eopnotsupp_fallback_and_partial_cleanup(tmp_path: Path) -> None:
    link_calls = {"count": 0}

    def _eopnotsupp(*args: object, **kwargs: object) -> None:
        link_calls["count"] += 1
        raise OSError(errno.EOPNOTSUPP, "hardlinks unsupported")

    # 1. Path-based exclusive fallback succeeds when os.link raises EOPNOTSUPP
    path_target = tmp_path / "exclusive_path.txt"
    with patch("ctfshitcli.security.os.link", side_effect=_eopnotsupp):
        assert write_text_file_exclusive(path_target, "complete content") is True
        assert write_text_file_exclusive(path_target, "should not overwrite") is False
    assert link_calls["count"] >= 1
    assert path_target.read_text(encoding="utf-8") == "complete content"
    assert list(tmp_path.glob("*.tmp")) == []

    # 2. fd-based exclusive fallback reaches os.link(EOPNOTSUPP), falls back to O_CREAT|O_EXCL,
    #    and unlinks partial destination if fsync fails after destination creation.
    if supports_dir_fd():
        link_calls["count"] = 0
        dir_fd = os.open(tmp_path, os.O_RDONLY | getattr(os, "O_DIRECTORY"))
        real_fsync = os.fsync
        fsync_calls = {"count": 0}

        def _fail_dest_fsync(fd: int) -> None:
            fsync_calls["count"] += 1
            # Call 1 is staged temp file; call 2 is O_CREAT|O_EXCL fallback destination
            if fsync_calls["count"] >= 2:
                raise OSError("fsync failed on fallback dest")
            real_fsync(fd)

        fake_supports = set(os.supports_dir_fd)
        fake_supports.add(_eopnotsupp)
        try:
            with patch("ctfshitcli.security.os.link", _eopnotsupp), patch(
                "ctfshitcli.security.os.supports_dir_fd", fake_supports
            ), patch("ctfshitcli.security.os.fsync", side_effect=_fail_dest_fsync):
                with pytest.raises(OSError, match="fsync failed on fallback dest"):
                    write_regular_file_at_fd(dir_fd, "partial_fd.txt", "partial", exclusive=True)
        finally:
            os.close(dir_fd)
        assert link_calls["count"] == 1
        assert fsync_calls["count"] >= 2
        assert not os.path.lexists(tmp_path / "partial_fd.txt")
        assert list(tmp_path.glob("*.tmp")) == []


@pytest.mark.unit
def test_post_commit_dir_fsync_einval_does_not_fail_or_rollback(tmp_path: Path) -> None:
    target = tmp_path / "committed.json"
    target.write_text('{"step": 1}', encoding="utf-8")

    real_fsync = os.fsync
    dir_fsync_injected = {"called": False}

    def _fail_dir_fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            dir_fsync_injected["called"] = True
            raise OSError(errno.EINVAL, "directory fsync unsupported")
        real_fsync(fd)

    with patch("ctfshitcli.security.os.fsync", side_effect=_fail_dir_fsync):
        write_text_file_atomic(target, '{"step": 2}')

    if os.name == "posix":
        assert dir_fsync_injected["called"] is True
    assert target.read_text(encoding="utf-8") == '{"step": 2}'
    assert list(tmp_path.glob("*.tmp")) == []


@pytest.mark.unit
def test_read_safe_json_rejects_fifo_oversize_recursion_and_supports_fallback(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_text(json.dumps({"data": "x" * 200}), encoding="utf-8")
    with pytest.raises(ValueError, match="size limit"):
        read_safe_json_file(big, max_bytes=64)

    deep = tmp_path / "deep.json"
    deep.write_text('{"ok": true}', encoding="utf-8")
    with patch("ctfshitcli.security.json.loads", side_effect=RecursionError("max recursion")):
        with pytest.raises(ValueError, match="nesting too deep"):
            read_safe_json_file(deep)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.json"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="non-regular"):
            read_safe_json_file(fifo)
        if supports_dir_fd():
            dir_fd = os.open(tmp_path, os.O_RDONLY | getattr(os, "O_DIRECTORY"))
            try:
                with pytest.raises(ValueError, match="non-regular"):
                    read_safe_json_at_fd(dir_fd, "pipe.json")
            finally:
                os.close(dir_fd)

    small = tmp_path / "small.json"
    small.write_text('{"ok": 1}', encoding="utf-8")
    with patch("ctfshitcli.security.getattr", side_effect=lambda obj, name, default=None: 0 if name == "O_NOFOLLOW" else getattr(obj, name, default)):
        assert read_safe_json_file(small, max_bytes=1024) == {"ok": 1}


@pytest.mark.unit
def test_long_filename_export_write_size_limits_and_enolck_propagation(
    temp_workspace: Path,
    tmp_path: Path,
) -> None:
    # 1. Long 234-byte basename succeeds with short staging temp filename
    c1 = add_challenge("web/long-export", challenge_id=1, workspace_root=temp_workspace)["root"]
    (c1 / "README.md").write_text("Long export test.", encoding="utf-8")
    update_challenge_meta(c1, solved=True, flag="flag{long}")
    long_out = tmp_path / ("w" * 231 + ".md")
    ok, count, _ = export_writeups(temp_workspace, long_out)
    assert ok is True and count == 1
    assert long_out.is_file()

    # 2. Write-side size limit rejects oversized attempts.json without wiping readable history
    chal_dir = tmp_path / "size_chal"
    chal_dir.mkdir()
    assert log_attempt(chal_dir, 1, "c", "flag{1}", "incorrect", "No") is True
    attempts_path = chal_dir / ATTEMPTS_FILENAME
    before_attempts = attempts_path.read_bytes()
    with patch("ctfshitcli.submission_history.MAX_ATTEMPTS_JSON_BYTES", len(before_attempts) + 5):
        assert log_attempt(chal_dir, 1, "c", "flag{2}", "correct", "Yes") is False
    assert attempts_path.read_bytes() == before_attempts

    # 3. Write-side size limit rejects oversized .ctf_config.json without wiping readable config
    cfg_path = temp_workspace / ".ctf_config.json"
    before_cfg = cfg_path.read_bytes()
    with pytest.raises(ValueError, match="size limit"):
        write_secure_json_file(cfg_path, {"ctf_url": "https://ctf.example.invalid", "ctf_token": "x" * 100}, max_bytes=64)
    assert cfg_path.read_bytes() == before_cfg

    # 4. update_challenge_meta returns False when .challenge.json is absent
    missing_dir = tmp_path / "missing_meta_dir"
    missing_dir.mkdir()
    assert update_challenge_meta(missing_dir, solved=True) is False

    # 5. ENOLCK from fcntl.flock must propagate rather than silently proceeding unlocked
    if os.name == "posix":
        with patch("ctfshitcli.security.fcntl.flock", side_effect=OSError(errno.ENOLCK, "no locks available")):
            with pytest.raises(OSError) as exc_info:
                with directory_write_lock(tmp_path):
                    pass
            assert exc_info.value.errno == errno.ENOLCK

        # 6. Positive directory_write_lock deadline expiring before flock fails without calling flock (4905335730)
        flock_calls = 0
        times = iter([100.0, 100.0, 100.1, 100.2])

        def _counting_flock(fd: int, op: int) -> None:
            nonlocal flock_calls
            flock_calls += 1

        with patch("ctfshitcli.security.time.monotonic", side_effect=lambda: next(times, 100.2)):
            with patch("ctfshitcli.security.fcntl.flock", side_effect=_counting_flock):
                with pytest.raises(TimeoutError, match="directory flock"):
                    with directory_write_lock(tmp_path, timeout=0.05):
                        pass
        assert flock_calls == 0

        # timeout=0 still performs one immediate nonblocking flock probe
        with patch("ctfshitcli.security.fcntl.flock", side_effect=_counting_flock):
            with directory_write_lock(tmp_path, timeout=0.0):
                pass
        assert flock_calls == 2  # LOCK_EX|LOCK_NB + LOCK_UN
