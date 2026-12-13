"""Regression tests for attachment filename validation, safe streaming, cleanup, hardlinks, and description updates."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import aiohttp
import pytest
from click.testing import CliRunner

from ctfshitcli.api_client import APIError, CTFdAPIClient
from ctfshitcli.cli import cli
from ctfshitcli.file_downloader import (
    _extract_filename,
    download_challenge_files,
    download_file,
    validate_attachment_destination,
)
from ctfshitcli.workspace_manager import init_workspace
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.unit
@pytest.mark.parametrize(
    "bad_url",
    [
        "https://ctf.example.invalid/files/..",
        "https://ctf.example.invalid/files/.",
        "https://ctf.example.invalid/files/..%2Fevil.txt",
        "https://ctf.example.invalid/files/sub%5Cevil.txt",
        "https://ctf.example.invalid/files/C:evil.txt",
        "https://ctf.example.invalid/files/evil%00.txt",
    ],
)
def test_extract_filename_rejects_traversal_and_control_names(bad_url: str) -> None:
    with pytest.raises(ValueError):
        _extract_filename(bad_url, fallback="challenge_1_file")


@pytest.mark.unit
def test_validate_attachment_destination_rejects_protected_duplicates_and_symlinks(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()

    for protected in [
        ".ctf_config.json",
        ".challenge.json",
        "flags.csv",
        "attempts.json",
        "ctf_client.log",
        "README.md",
        "readme.md",
        "challenge_description.md",
    ]:
        with pytest.raises(ValueError):
            validate_attachment_destination(dest, protected)

    seen: set[str] = set()
    p1 = validate_attachment_destination(dest, "payload.bin", seen_names=seen)
    assert p1 == dest.resolve() / "payload.bin"
    with pytest.raises(ValueError, match="Duplicate"):
        validate_attachment_destination(dest, "Payload.bin", seen_names=seen)

    outside = tmp_path / "outside.txt"
    outside.write_text("keep", encoding="utf-8")
    link = dest / "sym.bin"
    link.symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        validate_attachment_destination(dest, "sym.bin")


@pytest.mark.integration
async def test_streaming_unknown_and_invalid_content_length_and_temp_cleanup(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    from ctfshitcli.file_downloader import _parse_content_length

    assert _parse_content_length(None) is None
    assert _parse_content_length("not-a-number") is None
    assert _parse_content_length("²") is None
    assert _parse_content_length("³") is None
    assert _parse_content_length("١٢٣") is None
    assert _parse_content_length("-5") is None
    assert _parse_content_length("0") is None
    assert _parse_content_length("1024") == 1024

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        assert api.session is not None

        # Unknown Content-Length (chunked transfer without Content-Length) still streams cleanly
        mock_ctfd_server.queue_response(
            "GET",
            "/files/badcl.bin",
            200,
            chunks=[b"abc", b"def"],
        )
        p = await download_file(api.session, f"{mock_ctfd_server.base_url}/files/badcl.bin", tmp_path / "badcl.bin")
        assert p.read_bytes() == b"abcdef"
        assert not list(tmp_path.glob("*.part"))

        # Interrupted stream cleans up temp file and preserves existing file
        existing = tmp_path / "keep.bin"
        existing.write_bytes(b"ORIGINAL-CONTENT")
        mock_ctfd_server.queue_response(
            "GET",
            "/files/abort.bin",
            200,
            chunks=[b"partial-", b"never-sent"],
            abort_after_chunks=1,
            headers={"Content-Length": "18"},
        )
        with pytest.raises(APIError):
            await download_file(api.session, f"{mock_ctfd_server.base_url}/files/abort.bin", existing)
        assert existing.read_bytes() == b"ORIGINAL-CONTENT"
        assert not [f for f in tmp_path.iterdir() if f.name.startswith(".keep.bin.")]


@pytest.mark.integration
async def test_cancellation_and_timeout_clean_up_temp_files(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    gate = asyncio.Event()
    target = tmp_path / "cancel.bin"
    target.write_bytes(b"VALID")

    mock_ctfd_server.queue_response("GET", "/files/slow.bin", 200, raw_body=b"NEW", delay_event=gate)

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok", timeout=1) as api:
        assert api.session is not None
        task = asyncio.create_task(
            download_file(api.session, f"{mock_ctfd_server.base_url}/files/slow.bin", target)
        )
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        gate.set()

    assert target.read_bytes() == b"VALID"
    assert not [f for f in tmp_path.iterdir() if ".part" in f.name]

    # Timeout test with short ClientTimeout
    gate2 = asyncio.Event()
    mock_ctfd_server.queue_response("GET", "/files/timeout.bin", 200, raw_body=b"NEW", delay_event=gate2)
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=0.1)) as short_sess:
        with pytest.raises(APIError):
            await download_file(short_sess, f"{mock_ctfd_server.base_url}/files/timeout.bin", target)
        gate2.set()

    assert target.read_bytes() == b"VALID"
    assert not [f for f in tmp_path.iterdir() if ".part" in f.name]


@pytest.mark.integration
async def test_overwrite_breaks_hardlinks_and_rejects_symlinks_and_dirs(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside_sentinel.bin"
    outside.write_bytes(b"SENTINEL")

    dest_dir = tmp_path / "dest"
    dest_dir.mkdir()
    hl = dest_dir / "hardlinked.bin"
    os.link(outside, hl)

    sym = dest_dir / "sym.bin"
    sym.symlink_to(outside)

    dangling = dest_dir / "dangling.bin"
    dangling.symlink_to(tmp_path / "does_not_exist")

    subdir = dest_dir / "subdir.bin"
    subdir.mkdir()

    mock_ctfd_server.queue_response("GET", "/files/hl", 200, raw_body=b"NEW-CONTENT")
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        assert api.session is not None
        await download_file(api.session, f"{mock_ctfd_server.base_url}/files/hl", hl)
        assert hl.read_bytes() == b"NEW-CONTENT"
        assert outside.read_bytes() == b"SENTINEL"

        for bad_target in (sym, dangling, subdir):
            with pytest.raises(APIError):
                await download_file(api.session, f"{mock_ctfd_server.base_url}/files/hl", bad_target)
            assert outside.read_bytes() == b"SENTINEL"


@pytest.mark.integration
async def test_description_update_safety_symlinks_hardlinks_and_preservation(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside_notes.md"
    outside.write_text("OUTSIDE-UNTOUCHED", encoding="utf-8")

    # 1. Hardlinked README.md with placeholder breaks hardlink on update
    d1 = tmp_path / "d1"
    d1.mkdir()
    hl_readme = d1 / "README.md"
    outside_hl = tmp_path / "hl_src.md"
    outside_hl.write_text("# C\n<!-- Paste the challenge description here -->\n", encoding="utf-8")
    os.link(outside_hl, hl_readme)

    mock_ctfd_server.challenge_overrides[201] = {
        "id": 201,
        "name": "Desc Safety",
        "category": "misc",
        "value": 100,
        "description": "Injected Description",
        "files": ["/files/d1.txt"],
    }
    mock_ctfd_server.queue_response("GET", "/files/d1.txt", 200, raw_body=b"ok")

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        await download_challenge_files(api, 201, d1, show_progress=False)
        assert "Injected Description" in hl_readme.read_text(encoding="utf-8")
        assert "<!-- Paste the challenge description here -->" in outside_hl.read_text(encoding="utf-8")

        # 2. Symlink README.md is never overwritten
        d2 = tmp_path / "d2"
        d2.mkdir()
        (d2 / "README.md").symlink_to(outside)
        mock_ctfd_server.queue_response("GET", "/files/d1.txt", 200, raw_body=b"ok")
        await download_challenge_files(api, 201, d2, show_progress=False)
        assert outside.read_text(encoding="utf-8") == "OUTSIDE-UNTOUCHED"

        # 3. Existing challenge_description.md is preserved (not overwritten)
        d3 = tmp_path / "d3"
        d3.mkdir()
        (d3 / "challenge_description.md").write_text("User custom notes", encoding="utf-8")
        mock_ctfd_server.queue_response("GET", "/files/d1.txt", 200, raw_body=b"ok")
        await download_challenge_files(api, 201, d3, show_progress=False)
        assert (d3 / "challenge_description.md").read_text(encoding="utf-8") == "User custom notes"


@pytest.mark.cli
def test_cli_pull_unsafe_dest_dir_symlink_exits_nonzero(
    mock_ctfd_server: MockCTFdServer,
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, mock_ctfd_server.base_url, "ctfd_synthetic_tok", "Demo")
    real_out = tmp_path / "real_out"
    real_out.mkdir()
    sym_out = tmp_path / "sym_out"
    sym_out.symlink_to(real_out)

    monkeypatch.chdir(ws)
    res = cli_runner.invoke(cli, ["pull", "--id", "1", "--out", str(sym_out)])
    assert res.exit_code != 0


@pytest.mark.integration
async def test_download_challenge_files_progress_rejection_and_extraction_failure_paths(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    mock_ctfd_server.challenge_overrides[202] = {
        "id": 202,
        "name": "Mixed [red]Markup[/red]",
        "category": "misc",
        "value": 50,
        "description": "",
        "files": [
            "https://ctf.example.invalid/files/.ctf_config.json",
            "file:///etc/passwd",
            "/files/bad.zip",
        ],
    }
    mock_ctfd_server.queue_response("GET", "/files/bad.zip", 200, raw_body=b"not-a-zip")

    dest = tmp_path / "mixed"
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        res = await download_challenge_files(
            api, 202, dest, show_progress=True, extract=True, delete_archive=True
        )
    # Corrupted archive is retained even when delete_archive=True
    assert (dest / "bad.zip").exists()
    assert res == [dest.resolve() / "bad.zip"]


@pytest.mark.integration
async def test_progress_callback_failure_cleans_up_temp_file_and_preserves_existing(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    target = tmp_path / "prog_fail.bin"
    target.write_bytes(b"KEEP-EXISTING")

    class _ExplodingProgress:
        def update(self, task_id: object, **kwargs: object) -> None:
            if "advance" in kwargs:
                raise RuntimeError("progress render error")

    mock_ctfd_server.queue_response("GET", "/files/pf.bin", 200, raw_body=b"NEW-DATA")
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        assert api.session is not None
        with pytest.raises(RuntimeError, match="progress render error"):
            await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/pf.bin",
                target,
                progress=_ExplodingProgress(),  # type: ignore[arg-type]
                task_id=1,
            )

    assert target.read_bytes() == b"KEEP-EXISTING"
    assert not [f for f in tmp_path.iterdir() if ".part" in f.name]


@pytest.mark.integration
async def test_single_and_bulk_mode_consistency_on_rejected_and_http_error_files(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    mock_ctfd_server.challenge_overrides[203] = {
        "id": 203,
        "name": "Consistency",
        "category": "web",
        "value": 50,
        "description": "",
        "files": [
            "/files/good.txt",
            "file:///etc/passwd",
            "/files/missing.txt",
        ],
    }
    for _ in range(2):
        mock_ctfd_server.queue_response("GET", "/files/good.txt", 200, raw_body=b"OK")
        mock_ctfd_server.queue_response("GET", "/files/missing.txt", 404, body="Not Found")

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        res_prog = await download_challenge_files(api, 203, tmp_path / "p", show_progress=True)
        res_bulk = await download_challenge_files(api, 203, tmp_path / "b", show_progress=False)

    assert [p.name for p in res_prog] == ["good.txt"]
    assert [p.name for p in res_bulk] == ["good.txt"]
