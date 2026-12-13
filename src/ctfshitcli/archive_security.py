"""
Safe Archive Extraction Module (T2.2 / SEC-01).

Python 3.9+ standard-library only. Performs full preflight member validation,
bounded streamed extraction into a private staging directory, and controlled
no-overwrite commit into the destination directory.
"""

from __future__ import annotations

import errno
import logging
import math
import os
import re
import secrets
import shutil
import stat
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from ctfshitcli.security import ensure_contained_path, supports_dir_fd

logger = logging.getLogger(__name__)

_EXTRACTION_CHUNK_SIZE = 65536
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

SUPPORTED_ARCHIVE_SUFFIXES: Tuple[str, ...] = (
    ".zip",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tar.xz",
)

PROTECTED_ARCHIVE_TOP_NAMES: frozenset[str] = frozenset(
    {
        ".ctf_config.json",
        ".challenge.json",
        "flags.csv",
        "attempts.json",
        "ctf_client.log",
        "readme.md",
        "challenge_description.md",
    }
)

PROTECTED_ARCHIVE_ANY_DEPTH_NAMES: frozenset[str] = frozenset(
    {
        ".ctf_config.json",
        ".challenge.json",
    }
)


class ArchiveSecurityError(ValueError):
    """Raised when an archive violates extraction safety or resource policies."""


@dataclass(frozen=True)
class ArchiveLimits:
    """Resource boundaries enforced during archive preflight and streamed extraction."""

    max_archive_bytes: int = 256 * 1024 * 1024  # 256 MiB
    max_members: int = 1000
    max_file_bytes: int = 100 * 1024 * 1024  # 100 MiB
    max_total_bytes: int = 256 * 1024 * 1024  # 256 MiB
    max_path_depth: int = 32
    max_compression_ratio: Optional[float] = 100.0
    min_ratio_check_bytes: int = 1 * 1024 * 1024  # 1 MiB

    def __post_init__(self) -> None:
        for field_name in (
            "max_archive_bytes",
            "max_members",
            "max_file_bytes",
            "max_total_bytes",
            "max_path_depth",
            "min_ratio_check_bytes",
        ):
            val = getattr(self, field_name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{field_name} must be a positive integer, got {val!r}")
        if self.max_compression_ratio is not None:
            if isinstance(self.max_compression_ratio, bool) or not isinstance(
                self.max_compression_ratio, (int, float)
            ):
                raise ValueError(
                    f"max_compression_ratio must be a positive number or None, got {self.max_compression_ratio!r}"
                )
            ratio = float(self.max_compression_ratio)
            if not math.isfinite(ratio) or ratio <= 0.0:
                raise ValueError(
                    f"max_compression_ratio must be a finite positive number, got {self.max_compression_ratio!r}"
                )


@dataclass(frozen=True)
class _ValidatedMember:
    parts: Tuple[str, ...]
    is_dir: bool
    declared_size: int
    compressed_size: int
    source_index: int


def is_supported_archive(path: Path) -> bool:
    """Return True if `path` has a supported archive extension."""
    return path.name.lower().endswith(SUPPORTED_ARCHIVE_SUFFIXES)


def validate_archive_member_path(
    raw_name: str,
    *,
    is_dir: bool,
    max_depth: int,
) -> Optional[Tuple[str, ...]]:
    """
    Validate and normalize an archive member path into relative path components.

    Returns `None` only for benign root directory markers (`.` or `./`),
    or raises `ArchiveSecurityError` on any unsafe path construct.
    """
    if not isinstance(raw_name, str) or raw_name == "":
        raise ArchiveSecurityError("Archive member has an empty path.")

    if "\x00" in raw_name or any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in raw_name):
        raise ArchiveSecurityError("Archive member path contains control characters.")

    if "\\" in raw_name:
        raise ArchiveSecurityError(f"Archive member path contains backslashes: {raw_name!r}")

    if raw_name.startswith("/") or _WINDOWS_DRIVE_RE.match(raw_name):
        raise ArchiveSecurityError(f"Archive member path must be relative: {raw_name!r}")

    cleaned = raw_name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]

    if is_dir:
        cleaned = cleaned.rstrip("/")
        if cleaned in ("", "."):
            return None
    elif cleaned in ("", "."):
        raise ArchiveSecurityError(f"Invalid archive file member path: {raw_name!r}")

    if cleaned.endswith("/"):
        raise ArchiveSecurityError(f"Archive file member ends with '/': {raw_name!r}")

    parts = tuple(cleaned.split("/"))
    for seg in parts:
        if not seg or seg in (".", "..") or _WINDOWS_DRIVE_RE.match(seg):
            raise ArchiveSecurityError(
                f"Archive member path contains unsafe segment {seg!r}: {raw_name!r}"
            )

    if len(parts) > max_depth:
        raise ArchiveSecurityError(
            f"Archive member exceeds maximum path depth ({len(parts)} > {max_depth}): {raw_name!r}"
        )

    return parts


def _check_compression_ratio(
    uncompressed_bytes: int,
    compressed_bytes: int,
    limits: ArchiveLimits,
    context: str,
) -> None:
    if limits.max_compression_ratio is None:
        return
    if uncompressed_bytes < limits.min_ratio_check_bytes:
        return
    if compressed_bytes <= 0:
        raise ArchiveSecurityError(
            f"Archive {context} exceeds compression ratio boundary (0 compressed bytes)."
        )
    ratio = uncompressed_bytes / float(compressed_bytes)
    if ratio > limits.max_compression_ratio:
        raise ArchiveSecurityError(
            f"Archive {context} exceeds maximum compression ratio "
            f"({ratio:.1f}x > {limits.max_compression_ratio:.1f}x)."
        )


def _assert_dest_tree_safe_for_new_entries(
    dest_root: Path,
    entries: Sequence[_ValidatedMember],
    archive_name_cf: Optional[str],
) -> None:
    """Verify no existing symlinks, non-directories, or target collisions exist in `dest_root`."""
    dir_parts_set: Set[Tuple[str, ...]] = set()
    file_parts_set: Set[Tuple[str, ...]] = set()
    seen_casefold_files: Set[Tuple[str, ...]] = set()
    seen_casefold_dirs: Set[Tuple[str, ...]] = set()

    for entry in entries:
        parts = entry.parts
        cf_parts = tuple(p.lower() for p in parts)

        if cf_parts[0] in PROTECTED_ARCHIVE_TOP_NAMES or cf_parts[-1] in PROTECTED_ARCHIVE_ANY_DEPTH_NAMES:
            raise ArchiveSecurityError(
                f"Archive member targets protected workspace file: {'/'.join(parts)!r}"
            )

        if archive_name_cf is not None and len(parts) == 1 and cf_parts[0] == archive_name_cf:
            raise ArchiveSecurityError(
                f"Archive member cannot overwrite source archive: {'/'.join(parts)!r}"
            )

        # Register all parent prefixes as required directories
        for depth in range(1, len(parts)):
            parent_parts = parts[:depth]
            parent_cf = cf_parts[:depth]
            if parent_parts in file_parts_set or parent_cf in seen_casefold_files:
                raise ArchiveSecurityError(
                    f"Archive path conflicts between file and directory: {'/'.join(parent_parts)!r}"
                )
            dir_parts_set.add(parent_parts)
            seen_casefold_dirs.add(parent_cf)

        if entry.is_dir:
            if parts in file_parts_set or cf_parts in seen_casefold_files:
                raise ArchiveSecurityError(
                    f"Archive directory collides with file entry: {'/'.join(parts)!r}"
                )
            dir_parts_set.add(parts)
            seen_casefold_dirs.add(cf_parts)
        else:
            if cf_parts in seen_casefold_files:
                raise ArchiveSecurityError(
                    f"Archive contains duplicate destination path: {'/'.join(parts)!r}"
                )
            if parts in dir_parts_set or cf_parts in seen_casefold_dirs:
                raise ArchiveSecurityError(
                    f"Archive file collides with directory entry: {'/'.join(parts)!r}"
                )
            file_parts_set.add(parts)
            seen_casefold_files.add(cf_parts)

    # Check existing filesystem objects inside dest_root without following symlinks
    checked_dirs: Set[Tuple[str, ...]] = set()
    for entry in entries:
        cur = dest_root
        for idx, seg in enumerate(entry.parts):
            cur = cur / seg
            prefix = entry.parts[: idx + 1]
            is_final_file = (idx == len(entry.parts) - 1) and (not entry.is_dir)
            if not is_final_file and prefix in checked_dirs:
                continue
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                if not is_final_file:
                    checked_dirs.add(prefix)
                continue

            if stat.S_ISLNK(st.st_mode):
                raise ArchiveSecurityError(f"Refusing to traverse or overwrite symlink: {cur}")
            if is_final_file:
                raise ArchiveSecurityError(
                    f"Refusing to overwrite existing destination object: {cur}"
                )
            if not stat.S_ISDIR(st.st_mode):
                raise ArchiveSecurityError(
                    f"Unsafe non-directory ancestor in destination path: {cur}"
                )
            checked_dirs.add(prefix)


def _validate_zip_members(
    infos: Sequence[zipfile.ZipInfo],
    limits: ArchiveLimits,
    archive_size: int,
) -> List[_ValidatedMember]:
    if len(infos) > limits.max_members:
        raise ArchiveSecurityError(
            f"Archive exceeds maximum member count ({len(infos)} > {limits.max_members})."
        )

    validated: List[_ValidatedMember] = []
    declared_total = 0

    for idx, info in enumerate(infos):
        if not info.filename:
            raise ArchiveSecurityError("Archive member has an empty path.")
        unix_mode = info.external_attr >> 16
        ftype = stat.S_IFMT(unix_mode)
        if ftype != 0 and ftype not in (stat.S_IFREG, stat.S_IFDIR):
            raise ArchiveSecurityError(
                f"Archive member has unsupported filesystem object type: {info.filename!r}"
            )

        is_dir = info.is_dir()
        if ftype == stat.S_IFDIR and not is_dir:
            raise ArchiveSecurityError(
                f"Archive member has directory mode without trailing '/': {info.filename!r}"
            )
        if ftype == stat.S_IFREG and is_dir:
            raise ArchiveSecurityError(
                f"Archive member has file mode with directory marker: {info.filename!r}"
            )

        parts = validate_archive_member_path(
            info.filename, is_dir=is_dir, max_depth=limits.max_path_depth
        )
        if parts is None:
            continue

        if info.file_size < 0 or info.compress_size < 0:
            raise ArchiveSecurityError(f"Archive member has negative size: {info.filename!r}")
        if is_dir and info.file_size != 0:
            raise ArchiveSecurityError(f"Archive directory entry has non-zero size: {info.filename!r}")

        if info.file_size > limits.max_file_bytes:
            raise ArchiveSecurityError(
                f"Archive member exceeds maximum file size ({info.file_size} > {limits.max_file_bytes}): {info.filename!r}"
            )
        declared_total += info.file_size
        if declared_total > limits.max_total_bytes:
            raise ArchiveSecurityError(
                f"Archive exceeds maximum total extracted size ({declared_total} > {limits.max_total_bytes})."
            )

        _check_compression_ratio(info.file_size, info.compress_size, limits, f"member {info.filename!r}")
        validated.append(
            _ValidatedMember(
                parts=parts,
                is_dir=is_dir,
                declared_size=info.file_size,
                compressed_size=info.compress_size,
                source_index=idx,
            )
        )

    _check_compression_ratio(declared_total, archive_size, limits, "aggregate payload")
    return validated


def _collect_and_validate_tar_members(
    tf: tarfile.TarFile,
    limits: ArchiveLimits,
    archive_size: int,
) -> Tuple[List[_ValidatedMember], List[tarfile.TarInfo]]:
    raw_members: List[tarfile.TarInfo] = []
    validated: List[_ValidatedMember] = []
    declared_total = 0
    seen_count = 0

    while True:
        member = tf.next()
        if member is None:
            break
        seen_count += 1
        if seen_count > limits.max_members:
            raise ArchiveSecurityError(
                f"Archive exceeds maximum member count (> {limits.max_members})."
            )
        if (
            member.issym()
            or member.islnk()
            or member.ischr()
            or member.isblk()
            or member.isdev()
            or member.isfifo()
            or member.issparse()
            or any(k.startswith("GNU.sparse") for k in (member.pax_headers or {}))
            or not (member.isreg() or member.isdir())
        ):
            raise ArchiveSecurityError(
                f"Archive member has unsupported or unsafe tar type: {member.name!r}"
            )

        is_dir = member.isdir()
        parts = validate_archive_member_path(
            member.name, is_dir=is_dir, max_depth=limits.max_path_depth
        )
        if parts is None:
            continue

        if member.size < 0:
            raise ArchiveSecurityError(f"Archive member has negative size: {member.name!r}")
        if is_dir and member.size != 0:
            raise ArchiveSecurityError(f"Archive directory entry has non-zero size: {member.name!r}")

        if member.size > limits.max_file_bytes:
            raise ArchiveSecurityError(
                f"Archive member exceeds maximum file size ({member.size} > {limits.max_file_bytes}): {member.name!r}"
            )
        declared_total += member.size
        if declared_total > limits.max_total_bytes:
            raise ArchiveSecurityError(
                f"Archive exceeds maximum total extracted size ({declared_total} > {limits.max_total_bytes})."
            )

        source_index = len(raw_members)
        raw_members.append(member)
        validated.append(
            _ValidatedMember(
                parts=parts,
                is_dir=is_dir,
                declared_size=member.size,
                compressed_size=0,
                source_index=source_index,
            )
        )

    _check_compression_ratio(declared_total, archive_size, limits, "aggregate payload")
    return validated, raw_members


def _ensure_stage_subdirs(stage_root: Path, dir_parts: Tuple[str, ...]) -> Path:
    cur = stage_root
    for seg in dir_parts:
        cur = cur / seg
        cur.mkdir(mode=0o755, exist_ok=True)
    return cur


def _write_staged_stream(
    src_stream,
    target_path: Path,
    *,
    limits: ArchiveLimits,
    total_written_before: int,
    compressed_size: Optional[int],
    archive_size: int,
    member_label: str,
) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target_path, flags, 0o644)
    written = 0
    try:
        with os.fdopen(fd, "wb") as dst:
            fd = -1
            while True:
                chunk = src_stream.read(_EXTRACTION_CHUNK_SIZE)
                if not chunk:
                    break
                written += len(chunk)
                if written > limits.max_file_bytes:
                    raise ArchiveSecurityError(
                        f"Streamed member exceeds maximum file size ({written} > {limits.max_file_bytes}): {member_label!r}"
                    )
                if total_written_before + written > limits.max_total_bytes:
                    raise ArchiveSecurityError(
                        f"Streamed archive exceeds maximum total extracted size ({total_written_before + written} > {limits.max_total_bytes})."
                    )
                if compressed_size is not None:
                    _check_compression_ratio(written, compressed_size, limits, f"member {member_label!r}")
                _check_compression_ratio(
                    total_written_before + written, archive_size, limits, "aggregate payload"
                )
                dst.write(chunk)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    return written


def _commit_staged_tree_posix(
    dest_root: Path,
    stage_root: Path,
    entries: Sequence[_ValidatedMember],
) -> List[Path]:
    o_dir = getattr(os, "O_DIRECTORY")
    o_nofollow = getattr(os, "O_NOFOLLOW")
    root_fd = os.open(dest_root, os.O_RDONLY | o_dir | o_nofollow)
    created_dirs: List[Tuple[str, ...]] = []
    committed_files: List[Path] = []
    dir_fds: Dict[Tuple[str, ...], int] = {(): root_fd}

    def _open_dir_chain(dir_parts: Tuple[str, ...]) -> int:
        if dir_parts in dir_fds:
            return dir_fds[dir_parts]
        parent_fd = _open_dir_chain(dir_parts[:-1])
        seg = dir_parts[-1]
        try:
            os.mkdir(seg, 0o755, dir_fd=parent_fd)
            created_dirs.append(dir_parts)
        except FileExistsError:
            pass
        try:
            child_fd = os.open(seg, os.O_RDONLY | o_dir | o_nofollow, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ArchiveSecurityError(
                    f"Unsafe destination directory component: {'/'.join(dir_parts)!r}"
                ) from exc
            raise
        dir_fds[dir_parts] = child_fd
        return child_fd

    try:
        for entry in entries:
            if entry.is_dir:
                _open_dir_chain(entry.parts)
                continue

            parent_parts = entry.parts[:-1]
            filename = entry.parts[-1]
            parent_fd = _open_dir_chain(parent_parts)
            staged_file = stage_root.joinpath(*entry.parts)
            dest_file = dest_root.joinpath(*entry.parts)

            try:
                os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
                raise ArchiveSecurityError(
                    f"Refusing to overwrite existing destination object: {dest_file}"
                )
            except FileNotFoundError:
                pass

            if os.link in os.supports_dir_fd:
                try:
                    os.link(staged_file, filename, dst_dir_fd=parent_fd)
                    os.unlink(staged_file)
                except OSError as exc:
                    if exc.errno == errno.EEXIST:
                        raise ArchiveSecurityError(
                            f"Refusing to overwrite existing destination object: {dest_file}"
                        ) from exc
                    if exc.errno in (errno.EPERM, errno.ENOTSUP, errno.EXDEV):
                        os.replace(staged_file, dest_file)
                    else:
                        raise
            else:
                os.replace(staged_file, dest_file)
            committed_files.append(dest_file)

        return committed_files
    except Exception:
        for committed in reversed(committed_files):
            try:
                os.unlink(committed)
            except OSError:
                pass
        for dir_parts in sorted(created_dirs, key=len, reverse=True):
            try:
                os.rmdir(dest_root.joinpath(*dir_parts))
            except OSError:
                pass
        raise
    finally:
        for fd in dir_fds.values():
            try:
                os.close(fd)
            except OSError:
                pass


def _commit_staged_tree_fallback(
    dest_root: Path,
    stage_root: Path,
    entries: Sequence[_ValidatedMember],
) -> List[Path]:
    created_dirs: List[Path] = []
    committed_files: List[Path] = []
    try:
        for entry in entries:
            target = dest_root.joinpath(*entry.parts)
            ensure_contained_path(dest_root, target)
            if entry.is_dir:
                if not os.path.lexists(target):
                    target.mkdir(parents=True, mode=0o755)
                    created_dirs.append(target)
                else:
                    st = os.lstat(target)
                    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                        raise ArchiveSecurityError(f"Unsafe destination directory: {target}")
                continue

            if not os.path.lexists(target.parent):
                target.parent.mkdir(parents=True, mode=0o755)
                created_dirs.append(target.parent)
            if os.path.lexists(target):
                raise ArchiveSecurityError(f"Refusing to overwrite existing destination object: {target}")
            os.replace(stage_root.joinpath(*entry.parts), target)
            committed_files.append(target)
        return committed_files
    except Exception:
        for committed in reversed(committed_files):
            try:
                os.unlink(committed)
            except OSError:
                pass
        for d in sorted(created_dirs, key=lambda p: len(p.parts), reverse=True):
            try:
                d.rmdir()
            except OSError:
                pass
        raise


def extract_archive_safely(
    archive_path: Path,
    dest_dir: Path,
    *,
    delete_after: bool = False,
    password: Optional[str] = None,
    limits: Optional[ArchiveLimits] = None,
) -> List[Path]:
    """
    Safely validate and extract a `.zip` or `.tar.*` archive into `dest_dir`.

    Never calls `ZipFile.extract()` or `TarFile.extract()`, rejects unsafe member
    paths and special filesystem objects, preserves existing files, enforces
    resource boundaries, and deletes `archive_path` only after full commit.
    """
    active_limits = limits or ArchiveLimits()
    if not is_supported_archive(archive_path):
        raise ValueError(f"Unsupported archive format: {archive_path.name}")

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    if o_nofollow == 0:
        try:
            pre_stat = os.lstat(archive_path)
        except OSError as exc:
            raise ArchiveSecurityError(f"Archive is not accessible: {archive_path.name}") from exc
        if stat.S_ISLNK(pre_stat.st_mode) or not stat.S_ISREG(pre_stat.st_mode):
            raise ArchiveSecurityError(
                f"Refusing to extract non-regular or symlink archive: {archive_path.name}"
            )
    arc_fd: Optional[int] = None
    try:
        arc_fd = os.open(archive_path, os.O_RDONLY | o_nofollow | o_nonblock)
        arc_stat = os.fstat(arc_fd)
    except OSError as exc:
        if arc_fd is not None:
            try:
                os.close(arc_fd)
            except OSError:
                pass
        if exc.errno == errno.ELOOP:
            raise ArchiveSecurityError(
                f"Refusing to extract non-regular or symlink archive: {archive_path.name}"
            ) from exc
        raise ArchiveSecurityError(f"Archive is not accessible: {archive_path.name}") from exc

    if not stat.S_ISREG(arc_stat.st_mode):
        os.close(arc_fd)
        raise ArchiveSecurityError(f"Refusing to extract non-regular or symlink archive: {archive_path.name}")

    archive_size = arc_stat.st_size
    if archive_size > active_limits.max_archive_bytes:
        os.close(arc_fd)
        raise ArchiveSecurityError(
            f"Archive exceeds maximum compressed archive size "
            f"({archive_size} > {active_limits.max_archive_bytes}): {archive_path.name}"
        )

    try:
        dest_stat = os.lstat(dest_dir)
    except OSError as exc:
        os.close(arc_fd)
        raise ArchiveSecurityError(f"Extraction destination is not accessible: {dest_dir}") from exc
    if stat.S_ISLNK(dest_stat.st_mode) or not stat.S_ISDIR(dest_stat.st_mode):
        os.close(arc_fd)
        raise ArchiveSecurityError(f"Refusing to extract into symlink or non-directory: {dest_dir}")

    dest_root = dest_dir.resolve()
    archive_resolved = archive_path.resolve()
    archive_name_cf: Optional[str] = (
        archive_resolved.name.lower() if archive_resolved.parent == dest_root else None
    )
    is_zip = archive_path.name.lower().endswith(".zip")

    stage_root: Optional[Path] = None
    arc_fp = os.fdopen(arc_fd, "rb")
    try:
        if is_zip:
            with zipfile.ZipFile(arc_fp, "r") as zf:
                if password:
                    zf.setpassword(password.encode("utf-8"))
                infos = zf.infolist()
                entries = _validate_zip_members(infos, active_limits, archive_size)
                _assert_dest_tree_safe_for_new_entries(dest_root, entries, archive_name_cf)

                stage_root = dest_root / f".ctf_extract_{secrets.token_hex(8)}.tmp"
                stage_root.mkdir(mode=0o700)
                total_written = 0
                for entry in entries:
                    if entry.is_dir:
                        _ensure_stage_subdirs(stage_root, entry.parts)
                        continue
                    _ensure_stage_subdirs(stage_root, entry.parts[:-1])
                    info = infos[entry.source_index]
                    try:
                        with zf.open(info, "r") as src:
                            total_written += _write_staged_stream(
                                src,
                                stage_root.joinpath(*entry.parts),
                                limits=active_limits,
                                total_written_before=total_written,
                                compressed_size=info.compress_size,
                                archive_size=archive_size,
                                member_label=info.filename,
                            )
                    except RuntimeError as exc:
                        if "password" in str(exc).lower() or "bad password" in str(exc).lower():
                            raise ArchiveSecurityError(
                                f"Failed to extract {archive_path.name}: incorrect or missing archive password."
                            ) from exc
                        raise
        else:
            with tarfile.open(fileobj=arc_fp, mode="r:*") as tf:
                entries, members = _collect_and_validate_tar_members(tf, active_limits, archive_size)
                _assert_dest_tree_safe_for_new_entries(dest_root, entries, archive_name_cf)

                stage_root = dest_root / f".ctf_extract_{secrets.token_hex(8)}.tmp"
                stage_root.mkdir(mode=0o700)
                total_written = 0
                for entry in entries:
                    if entry.is_dir:
                        _ensure_stage_subdirs(stage_root, entry.parts)
                        continue
                    _ensure_stage_subdirs(stage_root, entry.parts[:-1])
                    member = members[entry.source_index]
                    src = tf.extractfile(member)
                    if src is None:
                        raise ArchiveSecurityError(
                            f"Unable to read tar member stream: {member.name!r}"
                        )
                    with src:
                        total_written += _write_staged_stream(
                            src,
                            stage_root.joinpath(*entry.parts),
                            limits=active_limits,
                            total_written_before=total_written,
                            compressed_size=None,
                            archive_size=archive_size,
                            member_label=member.name,
                        )

        arc_fp.close()
        if supports_dir_fd():
            committed = _commit_staged_tree_posix(dest_root, stage_root, entries)
        else:
            committed = _commit_staged_tree_fallback(dest_root, stage_root, entries)

        logger.info("Extracted %d file(s) from %s -> %s", len(committed), archive_path.name, dest_root)

        if delete_after:
            cur_stat = os.lstat(archive_path)
            if (
                stat.S_ISLNK(cur_stat.st_mode)
                or not stat.S_ISREG(cur_stat.st_mode)
                or (cur_stat.st_ino, cur_stat.st_dev) != (arc_stat.st_ino, arc_stat.st_dev)
            ):
                raise ArchiveSecurityError(
                    f"Archive changed before deletion; refusing to unlink: {archive_path.name}"
                )
            archive_path.unlink()
            logger.info("Deleted archive: %s", archive_path.name)

        return committed
    finally:
        if not arc_fp.closed:
            try:
                arc_fp.close()
            except OSError:
                pass
        if stage_root is not None and os.path.lexists(stage_root):
            shutil.rmtree(stage_root, ignore_errors=True)
