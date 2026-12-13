"""Regression tests for safe archive extraction and resource boundaries (T2.2 / SEC-01)."""

from __future__ import annotations

import io
import stat
import tarfile
import zipfile
from pathlib import Path
from typing import Literal

import pytest

from ctfshitcli.archive_security import (
    ArchiveLimits,
    ArchiveSecurityError,
    extract_archive_safely,
    validate_archive_member_path,
)
from ctfshitcli.file_downloader import _extract_archive


def _write_zip(path: Path, builder) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        builder(zf)
    return path


def _write_tar(path: Path, mode: Literal["w:gz", "w:bz2", "w:xz"], builder) -> Path:
    with tarfile.open(path, mode) as tf:
        builder(tf)
    return path


@pytest.mark.unit
@pytest.mark.parametrize("suffix,mode", [(".tar.gz", "w:gz"), (".tgz", "w:gz"), (".tar.bz2", "w:bz2"), (".tar.xz", "w:xz")])
def test_supported_tar_formats_and_valid_zip_extract_cleanly(tmp_path: Path, suffix: str, mode: Literal["w:gz", "w:bz2", "w:xz"]) -> None:
    dest = tmp_path / f"out_{suffix.replace('.', '_')}"
    dest.mkdir()
    tar_path = tmp_path / f"valid{suffix}"

    def build(tf: tarfile.TarFile) -> None:
        d = tarfile.TarInfo("./sub")
        d.type = tarfile.DIRTYPE
        d.mode = 0o777
        tf.addfile(d)

        f1 = tarfile.TarInfo("./sub/hello_üñîçødé.txt")
        data = b"hello"
        f1.size = len(data)
        f1.mode = 0o4777  # SUID/world-writable bits must NOT be restored
        tf.addfile(f1, io.BytesIO(data))

        f2 = tarfile.TarInfo("empty.txt")
        f2.size = 0
        tf.addfile(f2, io.BytesIO(b""))

    _write_tar(tar_path, mode, build)
    extracted = _extract_archive(tar_path, dest, delete_after=True)
    assert not tar_path.exists()
    assert len(extracted) == 2
    target_file = dest / "sub" / "hello_üñîçødé.txt"
    assert target_file.read_bytes() == b"hello"
    assert (dest / "empty.txt").read_bytes() == b""
    file_mode = stat.S_IMODE(target_file.stat().st_mode)
    assert (file_mode & stat.S_ISUID) == 0
    assert (file_mode & 0o002) == 0


@pytest.mark.unit
@pytest.mark.parametrize(
    "unsafe_name",
    [
        "../dest_evil/pwn.txt",
        "../../escape.txt",
        "/etc/passwd",
        "C:evil.txt",
        "sub\\..\\..\\evil.txt",
        "\\\\server\\share\\x.txt",
        "bad\x00name.txt",
        "sub/./x.txt",
        "",
    ],
)
def test_zip_and_tar_reject_unsafe_member_paths_without_touching_sentinel(
    tmp_path: Path,
    unsafe_name: str,
) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    sibling = tmp_path / "dest_evil"
    sibling.mkdir()
    sentinel = sibling / "pwn.txt"
    sentinel.write_text("SAFE", encoding="utf-8")

    # ZIP (stdlib zipfile truncates NUL bytes on read/write, so test NUL directly via validator as well)
    if "\x00" in unsafe_name:
        with pytest.raises(ArchiveSecurityError):
            validate_archive_member_path(unsafe_name, is_dir=False, max_depth=32)
    else:
        zpath = tmp_path / "bad.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("good.txt", b"should-not-commit")
            zi = zipfile.ZipInfo("placeholder.txt")
            zi.filename = unsafe_name
            zf.writestr(zi, b"PWNED")

        with pytest.raises((ArchiveSecurityError, ValueError)):
            extract_archive_safely(zpath, dest, delete_after=True)
        assert zpath.exists()
        assert sentinel.read_text(encoding="utf-8") == "SAFE"
        assert not (dest / "good.txt").exists()
        assert not list(dest.glob(".ctf_extract_*"))

    # TAR (skip empty name and NUL byte because C-string tar headers truncate at NUL)
    if unsafe_name and "\x00" not in unsafe_name:
        tpath = tmp_path / "bad.tar.gz"
        with tarfile.open(tpath, "w:gz") as tf:
            for name, payload in [("good.txt", b"should-not-commit"), (unsafe_name, b"PWNED")]:
                ti = tarfile.TarInfo(name)
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))

        with pytest.raises((ArchiveSecurityError, ValueError)):
            extract_archive_safely(tpath, dest, delete_after=True)
        assert tpath.exists()
        assert sentinel.read_text(encoding="utf-8") == "SAFE"
        assert not (dest / "good.txt").exists()
        assert not list(dest.glob(".ctf_extract_*"))


@pytest.mark.unit
def test_zip_rejects_symlinks_and_special_modes(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()

    zsym = tmp_path / "sym.zip"
    with zipfile.ZipFile(zsym, "w") as zf:
        zi = zipfile.ZipInfo("link.txt")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, b"/etc/passwd")

    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(zsym, dest)

    zfifo = tmp_path / "fifo.zip"
    with zipfile.ZipFile(zfifo, "w") as zf:
        zi = zipfile.ZipInfo("pipe")
        zi.external_attr = (stat.S_IFIFO | 0o600) << 16
        zf.writestr(zi, b"")

    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(zfifo, dest)


@pytest.mark.unit
@pytest.mark.parametrize(
    "member_type",
    [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE],
)
def test_tar_rejects_symlinks_hardlinks_devices_and_fifos(tmp_path: Path, member_type: bytes) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    tpath = tmp_path / "special.tar.gz"

    def build(tf: tarfile.TarFile) -> None:
        ti = tarfile.TarInfo("special_obj")
        ti.type = member_type
        if member_type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            ti.linkname = "/etc/passwd"
        tf.addfile(ti)

    _write_tar(tpath, "w:gz", build)
    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(tpath, dest, delete_after=True)
    assert tpath.exists()
    assert not (dest / "special_obj").exists()


@pytest.mark.unit
def test_archive_rejects_existing_files_protected_files_symlinks_and_duplicates(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    existing = dest / "notes.txt"
    existing.write_text("KEEP-ME", encoding="utf-8")

    # 1. Existing regular file collision
    z_col = tmp_path / "col.zip"
    _write_zip(z_col, lambda zf: zf.writestr("notes.txt", b"OVERWRITE"))
    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(z_col, dest)
    assert existing.read_text(encoding="utf-8") == "KEEP-ME"

    # 2. Protected workspace metadata
    for prot in [".ctf_config.json", "sub/.challenge.json", "README.md", "flags.csv"]:
        zp = tmp_path / "prot.zip"
        _write_zip(zp, lambda zf, p=prot: zf.writestr(p, b"evil"))
        with pytest.raises(ArchiveSecurityError):
            extract_archive_safely(zp, dest)

    # 3. Existing symlink ancestor inside dest
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (dest / "linked_sub").symlink_to(outside_dir)
    z_sym_anc = tmp_path / "sym_anc.zip"
    _write_zip(z_sym_anc, lambda zf: zf.writestr("linked_sub/evil.txt", b"pwn"))
    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(z_sym_anc, dest)
    assert not (outside_dir / "evil.txt").exists()

    # 4. Duplicate destination inside archive
    z_dup = tmp_path / "dup.zip"
    with zipfile.ZipFile(z_dup, "w") as zf:
        zf.writestr("a.txt", b"1")
        zf.writestr("a.txt", b"2")
    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(z_dup, dest)

    # 5. File vs directory collision inside archive
    z_fdir = tmp_path / "fdir.zip"
    with zipfile.ZipFile(z_fdir, "w") as zf:
        zf.writestr("sub", b"file-first")
        zf.writestr("sub/child.txt", b"child")
    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(z_fdir, dest)


@pytest.mark.unit
def test_archive_resource_limits_enforced(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()

    # 1. max_members
    z_mem = tmp_path / "mem.zip"
    _write_zip(z_mem, lambda zf: [zf.writestr(f"f{i}.txt", b"x") for i in range(4)])
    with pytest.raises(ArchiveSecurityError, match="member"):
        extract_archive_safely(z_mem, dest, limits=ArchiveLimits(max_members=3))

    # 2. max_file_bytes
    z_file = tmp_path / "file.zip"
    _write_zip(z_file, lambda zf: zf.writestr("big.bin", b"A" * 100))
    with pytest.raises(ArchiveSecurityError, match="size"):
        extract_archive_safely(z_file, dest, limits=ArchiveLimits(max_file_bytes=50))

    # 3. max_total_bytes
    z_tot = tmp_path / "tot.zip"
    _write_zip(z_tot, lambda zf: [zf.writestr("a.bin", b"A" * 40), zf.writestr("b.bin", b"B" * 40)])
    with pytest.raises(ArchiveSecurityError, match="total"):
        extract_archive_safely(z_tot, dest, limits=ArchiveLimits(max_total_bytes=60))

    # 4. max_path_depth
    z_depth = tmp_path / "depth.zip"
    _write_zip(z_depth, lambda zf: zf.writestr("a/b/c/d.txt", b"x"))
    with pytest.raises(ArchiveSecurityError, match="depth"):
        extract_archive_safely(z_depth, dest, limits=ArchiveLimits(max_path_depth=3))

    # 5. max_compression_ratio (only enforced above min_ratio_check_bytes)
    z_ratio = tmp_path / "ratio.zip"
    _write_zip(z_ratio, lambda zf: zf.writestr("zeros.bin", b"\x00" * 4096))
    # Small check threshold triggers ratio rejection
    with pytest.raises(ArchiveSecurityError, match="ratio"):
        extract_archive_safely(
            z_ratio,
            dest,
            limits=ArchiveLimits(max_compression_ratio=10.0, min_ratio_check_bytes=1024),
        )
    # Default min_ratio_check_bytes (1 MiB) allows small compressible files
    ok = extract_archive_safely(z_ratio, dest)
    assert len(ok) == 1


@pytest.mark.unit
def test_corrupted_archive_fails_cleanly_and_retains_archive(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    bad_zip = tmp_path / "corrupt.zip"
    bad_zip.write_bytes(b"PK\x03\x04corrupted")
    with pytest.raises(Exception):
        extract_archive_safely(bad_zip, dest, delete_after=True)
    assert bad_zip.exists()
    assert not list(dest.iterdir())


@pytest.mark.unit
def test_archive_rejects_symlink_archive_symlink_dest_self_overwrite_and_sparse_tar(
    tmp_path: Path,
) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    real_zip = tmp_path / "real.zip"
    _write_zip(real_zip, lambda zf: zf.writestr("ok.txt", b"1"))

    sym_zip = tmp_path / "sym.zip"
    sym_zip.symlink_to(real_zip)
    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(sym_zip, dest)

    sym_dest = tmp_path / "sym_dest"
    sym_dest.symlink_to(dest)
    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(real_zip, sym_dest)

    # Self-overwrite: archive inside dest_dir containing member with same name
    in_dest = dest / "bundle.zip"
    _write_zip(in_dest, lambda zf: zf.writestr("bundle.zip", b"evil"))
    with pytest.raises(ArchiveSecurityError, match="source archive"):
        extract_archive_safely(in_dest, dest)

    # Sparse PAX header in tar
    sparse_tar = tmp_path / "sparse.tar.gz"
    with tarfile.open(sparse_tar, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        ti = tarfile.TarInfo("sparse.bin")
        ti.size = 4
        ti.pax_headers = {"GNU.sparse.major": "1"}
        tf.addfile(ti, io.BytesIO(b"data"))
    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(sparse_tar, dest)


@pytest.mark.unit
def test_wrong_zip_password_streamed_limit_and_non_dir_fd_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    zpath = tmp_path / "enc.zip"
    _write_zip(zpath, lambda zf: zf.writestr("secret.txt", b"hello"))

    def _bad_pwd_open(self, *args, **kwargs):
        raise RuntimeError("Bad password for file 'secret.txt'")

    monkeypatch.setattr(zipfile.ZipFile, "open", _bad_pwd_open)
    with pytest.raises(ArchiveSecurityError, match="password"):
        extract_archive_safely(zpath, dest, delete_after=True, password="wrong")
    assert zpath.exists()
    assert not (dest / "secret.txt").exists()
    assert not list(dest.glob(".ctf_extract_*"))

    monkeypatch.undo()

    # Streamed byte-limit check via _write_staged_stream with small chunked stream exceeding limit
    from ctfshitcli.archive_security import _write_staged_stream

    stage_file = dest / "stream_limit.bin"
    with pytest.raises(ArchiveSecurityError, match="Streamed member exceeds"):
        _write_staged_stream(
            io.BytesIO(b"A" * 200),
            stage_file,
            limits=ArchiveLimits(max_file_bytes=50, max_total_bytes=500),
            total_written_before=0,
            compressed_size=None,
            archive_size=100,
            member_label="spoof.bin",
        )

    # Non-dir_fd fallback succeeds for valid archive and rejects collision
    monkeypatch.setattr("ctfshitcli.archive_security.supports_dir_fd", lambda: False)
    fallback_dest = tmp_path / "fb_dest"
    fallback_dest.mkdir()
    res = extract_archive_safely(zpath, fallback_dest, delete_after=False)
    assert res == [fallback_dest.resolve() / "secret.txt"]
    assert (fallback_dest / "secret.txt").read_bytes() == b"hello"
    with pytest.raises(ArchiveSecurityError):
        extract_archive_safely(zpath, fallback_dest)
