"""Characterization tests for src/file_downloader.py intended baseline behavior."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from ctfshitcli.api_client import APIError, CTFdAPIClient
from ctfshitcli.file_downloader import (
    _extract_archive,
    _extract_filename,
    _resolve_file_url,
    download_challenge_files,
    download_file,
)
from tests.fixtures.mock_ctfd_server import MockCTFdServer


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_tar_gz_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.unit
def test_resolve_file_url_and_extract_filename_characterization() -> None:
    assert (
        _resolve_file_url("https://ctf.example.invalid/", "/files/hash/app.zip?token=1")
        == "https://ctf.example.invalid/files/hash/app.zip?token=1"
    )
    assert (
        _resolve_file_url("https://ctf.example.invalid", "files/hash/app.zip")
        == "https://ctf.example.invalid/files/hash/app.zip"
    )
    assert (
        _resolve_file_url("https://ctf.example.invalid", "https://cdn.example.invalid/a.bin?sig=abc")
        == "https://cdn.example.invalid/a.bin?sig=abc"
    )
    assert _extract_filename("https://ctf.example.invalid/files/abc/chall.tar.gz?token=1") == "chall.tar.gz"
    assert _extract_filename("https://ctf.example.invalid/download", fallback="challenge_1_file") == "challenge_1_file"
    assert _extract_filename("https://ctf.example.invalid/", fallback="challenge_1_file") == "challenge_1_file"


@pytest.mark.integration
async def test_download_relative_absolute_and_external_signed_attachments(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    cdn_server = MockCTFdServer()
    await cdn_server.start()
    try:
        mock_ctfd_server.challenge_overrides[10] = {
            "id": 10,
            "name": "Multi Source",
            "category": "misc",
            "value": 100,
            "description": "Plain challenge description.",
            "files": [
                "/files/h1/rel.bin?token=t1",
                f"{mock_ctfd_server.base_url}/files/h2/abs.bin",
                f"{cdn_server.base_url}/bucket/ext.bin?sig=signedval&expires=9999",
            ],
        }
        mock_ctfd_server.queue_response("GET", "/files/h1/rel.bin", 200, raw_body=b"REL-DATA", content_type="application/octet-stream")
        mock_ctfd_server.queue_response("GET", "/files/h2/abs.bin", 200, raw_body=b"ABS-DATA", content_type="application/octet-stream")
        cdn_server.queue_response("GET", "/bucket/ext.bin", 200, raw_body=b"EXT-DATA", content_type="application/octet-stream")

        async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
            # Test both show_progress=True and show_progress=False modes
            dest_prog = tmp_path / "prog"
            dl_prog = await download_challenge_files(api, 10, dest_prog, show_progress=True)
            assert [p.name for p in dl_prog] == ["rel.bin", "abs.bin", "ext.bin"]
            assert (dest_prog / "rel.bin").read_bytes() == b"REL-DATA"
            assert (dest_prog / "abs.bin").read_bytes() == b"ABS-DATA"
            assert (dest_prog / "ext.bin").read_bytes() == b"EXT-DATA"
            assert (dest_prog / "challenge_description.md").read_text(encoding="utf-8") == "Plain challenge description."

            cdn_req = cdn_server.requests[-1]
            assert cdn_req.query == {"sig": "signedval", "expires": "9999"}

            # Bulk silent mode
            mock_ctfd_server.queue_response("GET", "/files/h1/rel.bin", 200, raw_body=b"REL-DATA", content_type="application/octet-stream")
            mock_ctfd_server.queue_response("GET", "/files/h2/abs.bin", 200, raw_body=b"ABS-DATA", content_type="application/octet-stream")
            cdn_server.queue_response("GET", "/bucket/ext.bin", 200, raw_body=b"EXT-DATA", content_type="application/octet-stream")
            dest_silent = tmp_path / "silent"
            dl_silent = await download_challenge_files(api, 10, dest_silent, show_progress=False)
            assert [p.name for p in dl_silent] == ["rel.bin", "abs.bin", "ext.bin"]
    finally:
        await cdn_server.stop()


@pytest.mark.integration
async def test_download_chunked_streaming_overwrite_and_skip(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    mock_ctfd_server.challenge_overrides[11] = {
        "id": 11,
        "name": "Chunked",
        "category": "web",
        "value": 100,
        "description": "",
        "files": ["/files/c1/blob.bin"],
    }
    mock_ctfd_server.queue_response(
        "GET",
        "/files/c1/blob.bin",
        200,
        chunks=[b"chunk1-", b"chunk2-", b"chunk3"],
        headers={"Content-Length": "20"},
    )
    dest_dir = tmp_path / "chal"
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        dl1 = await download_challenge_files(api, 11, dest_dir, overwrite=False, show_progress=False)
        assert dl1 == [dest_dir.resolve() / "blob.bin"]
        assert (dest_dir / "blob.bin").read_bytes() == b"chunk1-chunk2-chunk3"

        # Existing file skipped when overwrite=False (no GET /files/c1/blob.bin issued)
        req_count_before = len(mock_ctfd_server.requests)
        dl2 = await download_challenge_files(api, 11, dest_dir, overwrite=False, show_progress=True)
        assert dl2 == [dest_dir.resolve() / "blob.bin"]
        assert not any(r.path == "/files/c1/blob.bin" for r in mock_ctfd_server.requests[req_count_before:])

        # Explicit overwrite=True replaces content
        mock_ctfd_server.queue_response("GET", "/files/c1/blob.bin", 200, raw_body=b"REPLACED")
        dl3 = await download_challenge_files(api, 11, dest_dir, overwrite=True, show_progress=False)
        assert dl3 == [dest_dir.resolve() / "blob.bin"]
        assert (dest_dir / "blob.bin").read_bytes() == b"REPLACED"


@pytest.mark.integration
async def test_download_missing_files_and_closed_session_errors(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    client = CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok")
    # Missing files list raises ValueError when session is open
    async with client:
        with pytest.raises(ValueError, match="no attached files"):
            await download_challenge_files(client, 2, tmp_path / "empty")

    # Closed session (session is None) raises APIError
    mock_ctfd_server.challenge_overrides[12] = {
        "id": 12,
        "name": "Has File",
        "category": "web",
        "value": 50,
        "description": "",
        "files": ["/files/a/f.txt"],
    }
    # Use a client whose get_challenge works via monkeypatch or open->close:
    # Actually get_challenge connects if session is None, so test explicit session=None check
    # by closing after get_challenge or calling download_file directly.
    with pytest.raises(APIError, match="session is not open"):
        # Mock get_challenge so session remains None
        async def _fake_get_challenge(_cid: int) -> dict[str, object]:
            return {"id": 12, "name": "Has File", "files": ["/files/a/f.txt"]}

        client.session = None
        client.get_challenge = _fake_get_challenge  # type: ignore[method-assign]
        await download_challenge_files(client, 12, tmp_path / "closed")


@pytest.mark.integration
async def test_download_extract_zip_tar_retention_deletion_and_readme_update(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    zip_bytes = _make_zip_bytes({"src/app.py": b"print('ok')\n"})
    tar_bytes = _make_tar_gz_bytes({"notes/hint.txt": b"look closer\n"})

    mock_ctfd_server.challenge_overrides[13] = {
        "id": 13,
        "name": "Archive Chal",
        "category": "rev",
        "value": 150,
        "description": "Updated description from CTFd.",
        "files": ["/files/a1/bundle.zip", "/files/a2/extra.tar.gz"],
    }

    # Case 1: delete_archive=False retains archives and updates README placeholder
    dest_keep = tmp_path / "keep"
    dest_keep.mkdir()
    readme_keep = dest_keep / "README.md"
    readme_keep.write_text("# Title\n<!-- Paste the challenge description here -->\n", encoding="utf-8")

    mock_ctfd_server.queue_response("GET", "/files/a1/bundle.zip", 200, raw_body=zip_bytes)
    mock_ctfd_server.queue_response("GET", "/files/a2/extra.tar.gz", 200, raw_body=tar_bytes)

    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        res_keep = await download_challenge_files(
            api, 13, dest_keep, show_progress=False, extract=True, delete_archive=False
        )
        assert (dest_keep / "bundle.zip").exists()
        assert (dest_keep / "extra.tar.gz").exists()
        assert (dest_keep / "src" / "app.py").read_bytes() == b"print('ok')\n"
        assert (dest_keep / "notes" / "hint.txt").read_bytes() == b"look closer\n"
        assert (dest_keep / "bundle.zip") in res_keep
        assert (dest_keep / "src" / "app.py") in res_keep
        assert "Updated description from CTFd." in readme_keep.read_text(encoding="utf-8")
        assert not (dest_keep / "challenge_description.md").exists()

        # Case 2: delete_archive=True deletes archives and leaves README without placeholder untouched
        dest_del = tmp_path / "delete"
        dest_del.mkdir()
        readme_custom = dest_del / "README.md"
        readme_custom.write_text("Custom user notes only\n", encoding="utf-8")

        mock_ctfd_server.queue_response("GET", "/files/a1/bundle.zip", 200, raw_body=zip_bytes)
        mock_ctfd_server.queue_response("GET", "/files/a2/extra.tar.gz", 200, raw_body=tar_bytes)

        await download_challenge_files(
            api, 13, dest_del, show_progress=True, extract=True, delete_archive=True
        )
        assert not (dest_del / "bundle.zip").exists()
        assert not (dest_del / "extra.tar.gz").exists()
        assert (dest_del / "src" / "app.py").read_bytes() == b"print('ok')\n"
        assert readme_custom.read_text(encoding="utf-8") == "Custom user notes only\n"


@pytest.mark.unit
def test_extract_archive_password_zip_characterization(tmp_path: Path) -> None:
    # Build a legacy ZipCrypto-encrypted zip using Python or verify _extract_archive password path
    # Note: Python's zipfile.ZipFile cannot write encrypted zips directly without external tools,
    # so we test _extract_archive with a valid unencrypted zip + password argument (ignored when unencrypted)
    # and verify unsupported suffix raises ValueError.
    zpath = tmp_path / "sample.zip"
    zpath.write_bytes(_make_zip_bytes({"flag.txt": b"flag{demo}"}))
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    extracted = _extract_archive(zpath, out_dir, delete_after=False, password="unused")
    assert (out_dir / "flag.txt").read_bytes() == b"flag{demo}"
    assert len(extracted) == 1

    bad = tmp_path / "sample.rar"
    bad.write_bytes(b"Rar!")
    with pytest.raises(ValueError, match="Unsupported archive format"):
        _extract_archive(bad, tmp_path / "out")


@pytest.mark.integration
async def test_download_file_direct_http_error_raises_api_error(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    mock_ctfd_server.queue_response("GET", "/files/missing.bin", 404, body="Not found")
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        assert api.session is not None
        with pytest.raises(APIError, match="HTTP 404"):
            await download_file(api.session, f"{mock_ctfd_server.base_url}/files/missing.bin", tmp_path / "m.bin")
