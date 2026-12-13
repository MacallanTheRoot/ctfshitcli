"""Regression tests for download byte limits, shared budgets, temp-file privacy, and CLI resource flags (T2.6)."""

from __future__ import annotations

import asyncio
import gzip
import os
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner

from ctfshitcli.api_client import CTFdAPIClient
from ctfshitcli.cli import cli
from ctfshitcli.file_downloader import (
    DownloadBudget,
    DownloadLimits,
    DownloadResourceLimitError,
    _parse_content_length,
    download_challenge_files,
    download_file,
)
from ctfshitcli.workspace_manager import init_workspace
from tests.fixtures.mock_ctfd_server import MockCTFdServer


@pytest.mark.unit
def test_download_limits_validation_and_long_content_length() -> None:
    with pytest.raises(ValueError):
        DownloadLimits(max_file_bytes=0)
    with pytest.raises(ValueError):
        DownloadLimits(max_files=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        DownloadLimits(max_file_bytes=200, max_total_bytes=100)
    with pytest.raises(ValueError):
        DownloadLimits(request_timeout_seconds=float("inf"))

    # Excessively long numeric Content-Length (>18 ASCII digits) rejected safely
    assert _parse_content_length("9" * 100) is None
    assert _parse_content_length("1048576") == 1048576


@pytest.mark.integration
async def test_per_file_byte_limits_exact_boundary_and_declared_content_length(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    limits = DownloadLimits(max_file_bytes=10, max_total_bytes=100)
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        assert api.session is not None

        # Exact limit passes
        mock_ctfd_server.queue_response("GET", "/files/exact.bin", 200, raw_body=b"0123456789")
        p_ok = await download_file(
            api.session,
            f"{mock_ctfd_server.base_url}/files/exact.bin",
            tmp_path / "exact.bin",
            limits=limits,
        )
        assert p_ok.read_bytes() == b"0123456789"

        # 1 byte over limit rejected; existing file preserved & .part cleaned
        existing = tmp_path / "keep.bin"
        existing.write_bytes(b"KEEP_ME")
        mock_ctfd_server.queue_response(
            "GET",
            "/files/over.bin",
            200,
            chunks=[b"12345", b"67890", b"X"],
        )
        with pytest.raises(DownloadResourceLimitError):
            await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/over.bin",
                existing,
                limits=limits,
            )
        assert existing.read_bytes() == b"KEEP_ME"
        assert not [f for f in tmp_path.iterdir() if ".part" in f.name]

        # Oversized declared Content-Length rejected early before creating .part
        mock_ctfd_server.queue_response(
            "GET",
            "/files/big_cl.bin",
            200,
            raw_body=b"tiny",
            headers={"Content-Length": "999999"},
        )
        with pytest.raises(DownloadResourceLimitError):
            await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/big_cl.bin",
                tmp_path / "big_cl.bin",
                limits=limits,
            )
        assert not (tmp_path / "big_cl.bin").exists()

        # Underreported Content-Length & gzip compressed body still bounded by actual streamed bytes
        gz_payload = gzip.compress(b"A" * 25)
        mock_ctfd_server.queue_response(
            "GET",
            "/files/under_gz.bin",
            200,
            raw_body=gz_payload,
            headers={"Content-Length": str(len(gz_payload)), "Content-Encoding": "gzip"},
        )
        with pytest.raises(DownloadResourceLimitError):
            await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/under_gz.bin",
                tmp_path / "under_gz.bin",
                limits=DownloadLimits(max_file_bytes=12, max_total_bytes=100),
            )
        assert not (tmp_path / "under_gz.bin").exists()


@pytest.mark.integration
async def test_shared_download_budget_skip_accounting_and_bulk_exhaustion(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    mock_ctfd_server.challenge_overrides[42] = {
        "id": 42,
        "name": "Budget Test",
        "files": ["/files/skip_me.bin", "/files/a.bin", "/files/b.bin", "/files/c.bin"],
        "description": "",
    }
    dest = tmp_path / "chal42"
    dest.mkdir()
    (dest / "skip_me.bin").write_bytes(b"ALREADY_HERE_1234567890")

    mock_ctfd_server.queue_response("GET", "/files/a.bin", 200, raw_body=b"AAAAAA")  # 6 bytes
    mock_ctfd_server.queue_response("GET", "/files/b.bin", 200, raw_body=b"BBBBBB")  # 6 bytes (total 12 > 10)
    mock_ctfd_server.queue_response("GET", "/files/c.bin", 200, raw_body=b"CCCCCC")

    budget = DownloadBudget(DownloadLimits(max_file_bytes=10, max_total_bytes=10, max_files=5))
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
        downloaded = await download_challenge_files(
            api,
            42,
            dest,
            overwrite=False,
            show_progress=False,
            budget=budget,
        )

    assert (dest / "skip_me.bin").exists()
    assert (dest / "a.bin").read_bytes() == b"AAAAAA"
    assert not (dest / "b.bin").exists()
    assert not (dest / "c.bin").exists()
    assert budget.files_skipped == 1
    assert budget.files_downloaded == 1
    assert budget.exhausted is True
    assert len(downloaded) == 2  # skipped + a.bin


@pytest.mark.integration
async def test_redirect_chain_total_deadline_and_part_file_permissions(
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
) -> None:
    # 1. Slow redirect chain exceeds request_timeout_seconds
    gate = asyncio.Event()
    mock_ctfd_server.queue_response(
        "GET",
        "/files/r1.bin",
        302,
        headers={"Location": f"{mock_ctfd_server.base_url}/files/r2.bin"},
        delay_event=gate,
    )
    async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok", timeout=30) as api:
        assert api.session is not None
        task = asyncio.create_task(
            download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/r1.bin",
                tmp_path / "r1.bin",
                limits=DownloadLimits(request_timeout_seconds=0.1),
            )
        )
        await asyncio.sleep(0.25)
        gate.set()
        with pytest.raises(Exception):
            await task

    # 2. Temporary .part file created with 0o600 even under umask 0o000; new file committed as 0o644;
    #    overwriting existing 0o600 file preserves 0o600.
    observed_part_modes: list[int] = []

    class _ModeSpyProgress:
        def update(self, _task_id: object, **_kwargs: object) -> None:
            for p in tmp_path.iterdir():
                if ".part" in p.name:
                    observed_part_modes.append(stat.S_IMODE(p.stat().st_mode))

    old_umask = os.umask(0o000)
    try:
        mock_ctfd_server.queue_response("GET", "/files/perm1.bin", 200, chunks=[b"hello", b"world"])
        async with CTFdAPIClient(mock_ctfd_server.base_url, "ctfd_synthetic_tok") as api:
            assert api.session is not None
            p1 = await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/perm1.bin",
                tmp_path / "perm1.bin",
                progress=_ModeSpyProgress(),  # type: ignore[arg-type]
                task_id=1,
            )
            assert observed_part_modes and all(m == 0o600 for m in observed_part_modes)
            assert stat.S_IMODE(p1.stat().st_mode) == 0o644

            p1.chmod(0o600)
            mock_ctfd_server.queue_response("GET", "/files/perm1.bin", 200, raw_body=b"updated")
            await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/perm1.bin",
                p1,
            )
            assert stat.S_IMODE(p1.stat().st_mode) == 0o600

            # Restrictive umask 0o077 must produce 0o600 for new attachments
            os.umask(0o077)
            mock_ctfd_server.queue_response("GET", "/files/perm_umask.bin", 200, raw_body=b"private")
            p2 = await download_file(
                api.session,
                f"{mock_ctfd_server.base_url}/files/perm_umask.bin",
                tmp_path / "perm_umask.bin",
            )
            assert stat.S_IMODE(p2.stat().st_mode) == 0o600
    finally:
        os.umask(old_umask)


@pytest.mark.cli
def test_cli_pull_resource_flag_validation_and_bulk_budget(
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.invalid", "ctfd_synthetic_tok", "Demo")
    monkeypatch.chdir(ws)

    # Invalid bounds rejected with exit code 2
    assert cli_runner.invoke(cli, ["pull", "--max-file-mb", "0"]).exit_code == 2
    assert cli_runner.invoke(cli, ["pull", "--max-file-mb", "200", "--max-total-mb", "100"]).exit_code == 2
    assert cli_runner.invoke(cli, ["pull", "--max-extract-mb", "-1"]).exit_code == 2


@pytest.mark.integration
async def test_cli_pull_all_shares_single_budget_across_challenges(
    cli_runner: CliRunner,
    mock_ctfd_server: MockCTFdServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ctfshitcli import file_downloader

    ws = tmp_path / "ws_bulk"
    ws.mkdir()
    init_workspace(ws, mock_ctfd_server.base_url, "ctfd_synthetic_tok", "BulkBudget")
    monkeypatch.chdir(ws)

    # MockCTFdServer default challenges 1, 2, 3 -> override 1 and 2 with 700 KiB files each
    mock_ctfd_server.challenge_overrides[1] = {
        "id": 1,
        "name": "One",
        "files": ["/files/one.bin"],
        "description": "",
    }
    mock_ctfd_server.challenge_overrides[2] = {
        "id": 2,
        "name": "Two",
        "files": ["/files/two.bin"],
        "description": "",
    }
    mock_ctfd_server.challenge_overrides[3] = {
        "id": 3,
        "name": "Three",
        "files": [],
        "description": "",
    }
    mock_ctfd_server.queue_response("GET", "/files/one.bin", 200, raw_body=b"A" * (700 * 1024))
    mock_ctfd_server.queue_response("GET", "/files/two.bin", 200, raw_body=b"B" * (700 * 1024))

    seen_budgets: list[DownloadBudget] = []
    orig_dcf = file_downloader.download_challenge_files

    async def _spy_dcf(*args: object, **kwargs: object) -> list[Path]:
        b = kwargs.get("budget")
        if isinstance(b, DownloadBudget):
            seen_budgets.append(b)
        return await orig_dcf(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(file_downloader, "download_challenge_files", _spy_dcf)

    res = await asyncio.to_thread(
        cli_runner.invoke,
        cli,
        ["pull", "--all", "--max-file-mb", "1", "--max-total-mb", "1"],
    )
    assert res.exit_code == 0
    assert len(seen_budgets) >= 2
    assert all(b is seen_budgets[0] for b in seen_budgets)
    assert seen_budgets[0].exhausted is True
    assert (ws / "web" / "easy-sqli" / "one.bin").exists()
    assert not (ws / "crypto" / "baby-rsa" / "two.bin").exists()
    # Remaining challenges (including #3) must still be scaffolded even after budget exhaustion
    assert (ws / "pwn" / "stack-overflow-101" / ".challenge.json").exists()

    # Single-challenge partial failure must report failed attachment in summary
    mock_ctfd_server.challenge_overrides[99] = {
        "id": 99,
        "name": "Partial",
        "files": ["/files/ok_part.bin", "/files/too_big_part.bin"],
        "description": "",
    }
    mock_ctfd_server.queue_response("GET", "/files/ok_part.bin", 200, raw_body=b"OK" * 1024)
    mock_ctfd_server.queue_response(
        "GET",
        "/files/too_big_part.bin",
        200,
        raw_body=b"X" * (2 * 1024 * 1024),
        headers={"Content-Length": str(2 * 1024 * 1024)},
    )
    single_out = tmp_path / "single_partial"
    res_single = await asyncio.to_thread(
        cli_runner.invoke,
        cli,
        ["pull", "--id", "99", "--out", str(single_out), "--max-file-mb", "1", "--max-total-mb", "1"],
    )
    assert res_single.exit_code == 0
    assert (single_out / "ok_part.bin").exists()
    assert not (single_out / "too_big_part.bin").exists()
    assert "too_big_part.bin" in res_single.output
