"""Unit tests for archive compressed-size bounds and incremental TAR metadata limits (T2.6)."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path
from typing import Optional

import pytest

from ctfshitcli.archive_security import (
    ArchiveLimits,
    ArchiveSecurityError,
    extract_archive_safely,
)


@pytest.mark.unit
def test_archive_limits_validation_rejects_invalid_values() -> None:
    with pytest.raises(ValueError):
        ArchiveLimits(max_archive_bytes=0)
    with pytest.raises(ValueError):
        ArchiveLimits(max_members=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ArchiveLimits(max_total_bytes=-5)
    with pytest.raises(ValueError):
        ArchiveLimits(max_compression_ratio=float("nan"))


@pytest.mark.unit
def test_max_archive_bytes_rejects_oversized_zip_and_tar_before_opening(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()

    zpath = tmp_path / "big.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("a.txt", b"hello world" * 20)

    tpath = tmp_path / "big.tar.gz"
    with tarfile.open(tpath, "w:gz") as tf:
        data = b"hello world" * 20
        ti = tarfile.TarInfo("a.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

    def _fail_zip(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("ZipFile should not be opened when max_archive_bytes is exceeded")

    def _fail_tar(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("tarfile.open should not be called when max_archive_bytes is exceeded")

    monkeypatch.setattr(zipfile, "ZipFile", _fail_zip)
    monkeypatch.setattr(tarfile, "open", _fail_tar)

    tiny_limits = ArchiveLimits(max_archive_bytes=10)
    with pytest.raises(ArchiveSecurityError, match="archive size"):
        extract_archive_safely(zpath, dest, limits=tiny_limits)
    with pytest.raises(ArchiveSecurityError, match="archive size"):
        extract_archive_safely(tpath, dest, limits=tiny_limits)
    assert zpath.exists()
    assert tpath.exists()


@pytest.mark.unit
def test_tar_incremental_metadata_stops_early_at_max_members(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    tpath = tmp_path / "many.tar.gz"

    with tarfile.open(tpath, "w:gz") as tf:
        for i in range(50):
            data = f"file-{i}".encode("utf-8")
            ti = tarfile.TarInfo(f"f_{i:02d}.txt")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    next_calls = 0
    orig_next = tarfile.TarFile.next

    def _spy_next(self: tarfile.TarFile) -> Optional[tarfile.TarInfo]:
        nonlocal next_calls
        next_calls += 1
        return orig_next(self)

    monkeypatch.setattr(tarfile.TarFile, "next", _spy_next)

    with pytest.raises(ArchiveSecurityError, match="maximum member count"):
        extract_archive_safely(tpath, dest, delete_after=True, limits=ArchiveLimits(max_members=5))

    # TarFile.__init__ reads firstmember via next() once, then our loop reads up to max_members + 1
    assert next_calls <= 7
    assert tpath.exists()
    assert list(dest.iterdir()) == []


@pytest.mark.unit
def test_archive_rejects_fifo_nonblocking_and_symlink_when_o_nofollow_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    dest = tmp_path / "dest"
    dest.mkdir()

    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "pipe.zip"
        os.mkfifo(fifo_path)
        with pytest.raises(ArchiveSecurityError, match="non-regular"):
            extract_archive_safely(fifo_path, dest)

    real_zip = tmp_path / "real.zip"
    with zipfile.ZipFile(real_zip, "w") as zf:
        zf.writestr("a.txt", b"ok")
    sym_zip = tmp_path / "sym.zip"
    sym_zip.symlink_to(real_zip)

    real_getattr = getattr

    def _no_o_nofollow(obj: object, name: str, *default: object) -> object:
        if obj is os and name == "O_NOFOLLOW":
            return 0
        return real_getattr(obj, name, *default)

    monkeypatch.setattr("ctfshitcli.archive_security.getattr", _no_o_nofollow, raising=False)
    with pytest.raises(ArchiveSecurityError, match="symlink"):
        extract_archive_safely(sym_zip, dest)
