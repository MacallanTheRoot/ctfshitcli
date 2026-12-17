"""Positive-inclusion local workspace export and validated atomic import (``T7.6``).

Note: ``tarfile`` is imported lazily inside export/import functions to preserve
the CLI startup import-isolation contract.
"""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import shutil
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from ctfshitcli import __version__
from ctfshitcli.models import (
    BundleFileEntry,
    PortabilityLimits,
    WorkspaceExportResult,
    WorkspaceImportResult,
)
from ctfshitcli.security import (
    ensure_contained_path,
    read_safe_json_file,
    redact_text,
    sanitize_url,
    strip_control_chars,
)
from ctfshitcli.workspace_manager import CHALLENGE_META_FILENAME, WORKSPACE_CONFIG_FILENAME

__all__ = [
    "PORTABILITY_FORMAT_VERSION",
    "export_workspace_bundle",
    "import_workspace_bundle",
]

PORTABILITY_FORMAT_VERSION = "1.0"
_ALLOWED_DOC_FILENAMES = frozenset({"readme.md", "notes.md", "writeup.md", "solution.md"})
_ALLOWED_CONFIG_KEYS = frozenset({"event_name", "ctf_url", "event_origin", "flat", "version", "created_at"})
_SECRET_KEY_TOKENS = ("flag", "token", "password", "secret", "session", "cookie", "api_key", "credential")
_EXCLUDED_SECRET_CATEGORIES = [
    "env_files",
    "tokens",
    "passwords",
    "flags",
    "sessions",
    "sqlite_caches",
    "attempts_history",
    "binary_attachments",
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_safe_regular_file(path: Path) -> bool:
    if not os.path.lexists(path):
        return False
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False
    if st.st_nlink > 1:
        return False
    return True


def _read_bounded_regular_file(path: Path, *, max_bytes: int) -> Tuple[bytes, bool]:
    """Read a regular non-symlink/non-hardlink file up to ``max_bytes`` without full allocation.

    Returns ``(data, exceeded_limit)``. Raises ``ValueError`` for symlinks,
    hardlinks, or non-regular files, and ``OSError`` on I/O errors.
    """
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    if o_nofollow:
        try:
            fd = os.open(path, os.O_RDONLY | o_nofollow | o_nonblock)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink target: {path}") from exc
            if exc.errno in (errno.EISDIR, errno.ENXIO):
                raise ValueError(f"Refusing non-regular file: {path}") from exc
            raise
    else:
        if not _is_safe_regular_file(path):
            raise ValueError(f"Refusing unsafe file: {path}")
        fd = os.open(path, os.O_RDONLY)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file: {path}")
        if st.st_nlink > 1:
            raise ValueError(f"Refusing hardlinked file: {path}")
        if st.st_size > max_bytes:
            os.close(fd)
            return b"", True
    except BaseException:
        os.close(fd)
        raise

    chunks: List[bytes] = []
    total_read = 0
    budget = max_bytes + 1
    with os.fdopen(fd, "rb") as handle:
        while total_read < budget:
            to_read = min(65536, budget - total_read)
            chunk = handle.read(to_read)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_bytes:
                return b"", True
            chunks.append(chunk)
    return b"".join(chunks), False


def _sanitize_config_payload(raw: Any) -> bytes:
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid {WORKSPACE_CONFIG_FILENAME}: expected JSON object.")
    cleaned: Dict[str, Any] = {}
    for key in sorted(_ALLOWED_CONFIG_KEYS):
        if key not in raw or raw[key] is None:
            continue
        val = raw[key]
        if key in ("ctf_url", "event_origin") and isinstance(val, str):
            cleaned[key] = sanitize_url(val)
        elif isinstance(val, str):
            cleaned[key] = strip_control_chars(redact_text(val))
        elif isinstance(val, (bool, int)):
            cleaned[key] = val
    return (json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _sanitize_challenge_meta_payload(raw: Any) -> bytes:
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid {CHALLENGE_META_FILENAME}: expected JSON object.")
    cleaned: Dict[str, Any] = {}
    for key, val in sorted(raw.items()):
        if not isinstance(key, str):
            continue
        low = key.lower()
        if any(tok in low for tok in _SECRET_KEY_TOKENS):
            continue
        if isinstance(val, str):
            cleaned[key] = strip_control_chars(redact_text(val))
        elif isinstance(val, (bool, int, float)) or val is None:
            cleaned[key] = val
        elif isinstance(val, list):
            safe_list: List[Any] = []
            for item in val:
                if isinstance(item, str):
                    safe_list.append(strip_control_chars(redact_text(item)))
                elif isinstance(item, (bool, int, float)) or item is None:
                    safe_list.append(item)
            cleaned[key] = safe_list
    return (json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _validate_archive_member_path(raw_name: str, *, max_path_len: int) -> Tuple[str, ...]:
    if not raw_name or len(raw_name) > max_path_len:
        raise ValueError(f"Invalid archive member path length: {raw_name!r}")
    if "\x00" in raw_name or "\\" in raw_name:
        raise ValueError(f"Unsafe archive member path: {raw_name!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_name):
        raise ValueError(f"Control characters in archive member path: {raw_name!r}")
    if raw_name.startswith("/"):
        raise ValueError(f"Absolute archive member path rejected: {raw_name!r}")
    if len(raw_name) >= 2 and raw_name[1] == ":" and raw_name[0].isalpha():
        raise ValueError(f"Drive-prefixed archive member path rejected: {raw_name!r}")
    parts = [p for p in raw_name.rstrip("/").split("/") if p != ""]
    if not parts:
        raise ValueError(f"Empty archive member path: {raw_name!r}")
    for seg in parts:
        if seg in (".", ".."):
            raise ValueError(f"Path traversal segment rejected in archive: {raw_name!r}")
    return tuple(parts)


def export_workspace_bundle(
    workspace_root: Path,
    output_path: Path,
    *,
    dry_run: bool = False,
    overwrite: bool = False,
    limits: Optional[PortabilityLimits] = None,
) -> WorkspaceExportResult:
    """Export allowlisted non-secret workspace files to a versioned ``.tar.gz`` bundle."""
    active_limits = limits or PortabilityLimits()
    root = Path(workspace_root)
    out_file = Path(output_path)

    if not root.exists() or not root.is_dir() or os.path.islink(root):
        return WorkspaceExportResult(
            bundle_path=out_file,
            workspace_root=root,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=(f"Workspace directory not found or unsafe: {root}",),
        )

    if not dry_run:
        if os.path.lexists(out_file):
            if os.path.islink(out_file) or not overwrite:
                return WorkspaceExportResult(
                    bundle_path=out_file,
                    workspace_root=root,
                    format_version=PORTABILITY_FORMAT_VERSION,
                    dry_run=dry_run,
                    errors=(f"Output bundle already exists (use --overwrite): {out_file}",),
                )
        if not out_file.parent.exists() or not out_file.parent.is_dir():
            return WorkspaceExportResult(
                bundle_path=out_file,
                workspace_root=root,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(f"Output parent directory does not exist: {out_file.parent}",),
            )

    staged_items: List[Tuple[BundleFileEntry, bytes]] = []
    warnings: List[str] = []
    skipped_entries = 0
    total_bytes = 0

    def _add_entry(rel_posix: str, data: bytes, kind: str) -> Optional[str]:
        nonlocal total_bytes
        arcname = f"workspace/{rel_posix}"
        if len(arcname) > active_limits.max_path_len:
            return f"Path exceeds portability limit ({len(arcname)} > {active_limits.max_path_len}): {arcname}"
        if len(staged_items) >= active_limits.max_files:
            return f"Export exceeds maximum file count limit ({active_limits.max_files})."
        if len(data) > active_limits.max_file_bytes:
            return f"File exceeds size limit ({len(data)} > {active_limits.max_file_bytes}): {rel_posix}"
        if total_bytes + len(data) > active_limits.max_total_bytes:
            return f"Export exceeds total bundle byte limit ({active_limits.max_total_bytes})."
        total_bytes += len(data)
        staged_items.append(
            (
                BundleFileEntry(
                    arcname=arcname,
                    size_bytes=len(data),
                    sha256=_sha256_bytes(data),
                    kind=kind,
                ),
                data,
            )
        )
        return None

    cfg_path = root / WORKSPACE_CONFIG_FILENAME
    if os.path.lexists(cfg_path):
        if _is_safe_regular_file(cfg_path):
            try:
                raw_cfg = read_safe_json_file(cfg_path, max_bytes=active_limits.max_file_bytes)
                cfg_bytes = _sanitize_config_payload(raw_cfg)
                err = _add_entry(WORKSPACE_CONFIG_FILENAME, cfg_bytes, "config")
                if err:
                    return WorkspaceExportResult(
                        bundle_path=out_file,
                        workspace_root=root,
                        format_version=PORTABILITY_FORMAT_VERSION,
                        dry_run=dry_run,
                        skipped_entries=skipped_entries,
                        warnings=tuple(warnings),
                        errors=(err,),
                    )
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                return WorkspaceExportResult(
                    bundle_path=out_file,
                    workspace_root=root,
                    format_version=PORTABILITY_FORMAT_VERSION,
                    dry_run=dry_run,
                    errors=(f"Failed to read {WORKSPACE_CONFIG_FILENAME}: {exc}",),
                )
        else:
            skipped_entries += 1
            warnings.append(f"Skipped unsafe {WORKSPACE_CONFIG_FILENAME}.")

    for cur_root, dirs, files in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(cur_root)
        kept_dirs: List[str] = []
        for d in sorted(dirs):
            d_path = cur_path / d
            if d in (".git", "__pycache__") or d.startswith(".") or os.path.islink(d_path):
                skipped_entries += 1
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        is_root = cur_path == root
        for fname in sorted(files):
            fpath = cur_path / fname
            if is_root and fname == WORKSPACE_CONFIG_FILENAME:
                continue
            if not _is_safe_regular_file(fpath):
                skipped_entries += 1
                continue

            rel_posix = fpath.relative_to(root).as_posix()
            if fname == CHALLENGE_META_FILENAME:
                try:
                    raw_meta = read_safe_json_file(fpath, max_bytes=active_limits.max_file_bytes)
                    meta_bytes = _sanitize_challenge_meta_payload(raw_meta)
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    warnings.append(f"Skipped invalid {rel_posix}: {exc}")
                    skipped_entries += 1
                    continue
                err = _add_entry(rel_posix, meta_bytes, "challenge_meta")
                if err:
                    return WorkspaceExportResult(
                        bundle_path=out_file,
                        workspace_root=root,
                        format_version=PORTABILITY_FORMAT_VERSION,
                        dry_run=dry_run,
                        skipped_entries=skipped_entries,
                        warnings=tuple(warnings),
                        errors=(err,),
                    )
            elif not is_root and fname.lower() in _ALLOWED_DOC_FILENAMES:
                try:
                    raw_bytes, exceeded = _read_bounded_regular_file(
                        fpath, max_bytes=active_limits.max_file_bytes
                    )
                    if exceeded:
                        warnings.append(f"Skipped oversized documentation file: {rel_posix}")
                        skipped_entries += 1
                        continue
                    text = raw_bytes.decode("utf-8")
                except (OSError, ValueError, UnicodeDecodeError):
                    warnings.append(f"Skipped unreadable or non-UTF-8 documentation file: {rel_posix}")
                    skipped_entries += 1
                    continue
                safe_bytes = strip_control_chars(redact_text(text), preserve_whitespace=True).encode("utf-8")
                err = _add_entry(rel_posix, safe_bytes, "documentation")
                if err:
                    return WorkspaceExportResult(
                        bundle_path=out_file,
                        workspace_root=root,
                        format_version=PORTABILITY_FORMAT_VERSION,
                        dry_run=dry_run,
                        skipped_entries=skipped_entries,
                        warnings=tuple(warnings),
                        errors=(err,),
                    )
            else:
                skipped_entries += 1

    entries = tuple(entry for entry, _ in staged_items)
    if dry_run:
        return WorkspaceExportResult(
            bundle_path=out_file,
            workspace_root=root,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=True,
            files_included=entries,
            total_bytes=total_bytes,
            skipped_entries=skipped_entries,
            warnings=tuple(warnings),
        )

    import tarfile

    manifest_obj = {
        "format_version": PORTABILITY_FORMAT_VERSION,
        "app_version": __version__,
        "created_at": _utc_now_iso(),
        "positive_inclusion": True,
        "excluded_secret_categories": _EXCLUDED_SECRET_CATEGORIES,
        "files": [
            {
                "arcname": entry.arcname,
                "size_bytes": entry.size_bytes,
                "sha256": entry.sha256,
                "kind": entry.kind,
            }
            for entry in entries
        ],
    }
    manifest_bytes = (json.dumps(manifest_obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".ctf_bundle_", suffix=".tar.gz", dir=str(out_file.parent))
    os.close(tmp_fd)
    tmp_path = Path(tmp_name)
    try:
        with tarfile.open(tmp_path, mode="w:gz") as tf:
            m_info = tarfile.TarInfo(name="manifest.json")
            m_info.size = len(manifest_bytes)
            m_info.mode = 0o644
            m_info.uid = 0
            m_info.gid = 0
            m_info.uname = ""
            m_info.gname = ""
            tf.addfile(m_info, io.BytesIO(manifest_bytes))

            for entry, data in staged_items:
                info = tarfile.TarInfo(name=entry.arcname)
                info.size = len(data)
                info.mode = 0o644
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                tf.addfile(info, io.BytesIO(data))

        if tmp_path.stat().st_size > active_limits.max_archive_bytes:
            raise ValueError(
                f"Generated archive exceeds size limit ({tmp_path.stat().st_size} > {active_limits.max_archive_bytes})."
            )
        os.replace(tmp_path, out_file)
    except BaseException as exc:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        if isinstance(exc, KeyboardInterrupt):
            raise
        return WorkspaceExportResult(
            bundle_path=out_file,
            workspace_root=root,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=False,
            warnings=tuple(warnings),
            errors=(f"Failed to write bundle: {exc}",),
        )

    return WorkspaceExportResult(
        bundle_path=out_file,
        workspace_root=root,
        format_version=PORTABILITY_FORMAT_VERSION,
        dry_run=False,
        files_included=entries,
        total_bytes=total_bytes,
        skipped_entries=skipped_entries,
        warnings=tuple(warnings),
    )


def import_workspace_bundle(
    bundle_path: Path,
    destination_root: Path,
    *,
    dry_run: bool = False,
    limits: Optional[PortabilityLimits] = None,
) -> WorkspaceImportResult:
    """Validate and atomically import a versioned workspace bundle without overwriting."""
    active_limits = limits or PortabilityLimits()
    bundle = Path(bundle_path)
    dest = Path(destination_root)

    if not os.path.lexists(bundle):
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=(f"Bundle not found: {bundle}",),
        )
    st = os.lstat(bundle)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=(f"Refusing unsafe bundle file (symlink/hardlink/non-regular): {bundle}",),
        )
    if st.st_size > active_limits.max_archive_bytes:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=(f"Bundle exceeds archive size limit ({st.st_size} > {active_limits.max_archive_bytes}).",),
        )

    import tarfile

    member_bytes: Dict[str, bytes] = {}
    seen_names: Set[str] = set()
    total_uncompressed = 0

    try:
        with tarfile.open(bundle, mode="r:gz") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk() or member.isfifo() or member.ischr() or member.isblk():
                    raise ValueError(f"Unsupported or unsafe tar member type: {member.name!r}")
                parts = _validate_archive_member_path(member.name, max_path_len=active_limits.max_path_len)
                norm_name = "/".join(parts)
                if norm_name in seen_names:
                    raise ValueError(f"Duplicate archive entry detected: {norm_name!r}")
                seen_names.add(norm_name)

                if member.isdir():
                    continue
                if not member.isreg():
                    raise ValueError(f"Unsupported tar member kind: {member.name!r}")
                if member.size < 0 or member.size > active_limits.max_file_bytes:
                    raise ValueError(
                        f"Archive member exceeds file size limit ({member.size} > {active_limits.max_file_bytes}): {norm_name}"
                    )
                if len(member_bytes) >= active_limits.max_files + 1:
                    raise ValueError(f"Archive exceeds maximum file count ({active_limits.max_files}).")
                total_uncompressed += member.size
                if total_uncompressed > active_limits.max_total_bytes:
                    raise ValueError(
                        f"Archive exceeds total uncompressed limit ({total_uncompressed} > {active_limits.max_total_bytes})."
                    )
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise ValueError(f"Could not read archive member: {norm_name}")
                payload = extracted.read(active_limits.max_file_bytes + 1)
                if len(payload) != member.size:
                    raise ValueError(f"Archive member byte length mismatch: {norm_name}")
                member_bytes[norm_name] = payload
    except (OSError, tarfile.TarError, ValueError) as exc:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=(f"Invalid or unsafe workspace bundle: {exc}",),
        )

    if "manifest.json" not in member_bytes:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=("Bundle is missing required manifest.json.",),
        )

    try:
        manifest = json.loads(member_bytes["manifest.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=(f"Corrupted manifest.json: {exc}",),
        )

    if not isinstance(manifest, dict):
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=("Invalid manifest.json: expected JSON object.",),
        )

    fmt_ver = manifest.get("format_version")
    if fmt_ver != PORTABILITY_FORMAT_VERSION:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=str(fmt_ver) if fmt_ver is not None else "unknown",
            dry_run=dry_run,
            errors=(
                f"Incompatible bundle format_version: {fmt_ver!r} (expected {PORTABILITY_FORMAT_VERSION!r}).",
            ),
        )

    raw_files = manifest.get("files")
    if not isinstance(raw_files, list):
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=("Invalid manifest.json: 'files' must be a list.",),
        )

    planned: List[BundleFileEntry] = []
    declared_names: Set[str] = set()
    for item in raw_files:
        if not isinstance(item, dict):
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=("Invalid manifest file entry: expected object.",),
            )
        arcname = item.get("arcname")
        expected_size = item.get("size_bytes")
        expected_sha = item.get("sha256")
        kind = item.get("kind")
        if (
            not isinstance(arcname, str)
            or not arcname.startswith("workspace/")
            or isinstance(expected_size, bool)
            or not isinstance(expected_size, int)
            or not isinstance(expected_sha, str)
            or not isinstance(kind, str)
        ):
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(f"Malformed manifest entry for {arcname!r}.",),
            )
        if arcname in declared_names:
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(f"Duplicate manifest entry: {arcname!r}",),
            )
        declared_names.add(arcname)
        if arcname not in member_bytes:
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(f"Manifest file missing from archive: {arcname}",),
            )
        actual = member_bytes[arcname]
        if len(actual) != expected_size or _sha256_bytes(actual) != expected_sha:
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(f"Checksum or size mismatch for {arcname}.",),
            )
        planned.append(
            BundleFileEntry(
                arcname=arcname,
                size_bytes=expected_size,
                sha256=expected_sha,
                kind=kind,
            )
        )

    extra_members = sorted(set(member_bytes.keys()) - declared_names - {"manifest.json"})
    if extra_members:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=(f"Archive contains undeclared files: {', '.join(extra_members[:5])}",),
        )

    if os.path.lexists(dest) and os.path.islink(dest):
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=(f"Refusing symlink destination directory: {dest}",),
        )

    conflicts: List[str] = []
    target_pairs: List[Tuple[Path, str, bytes]] = []
    for entry in planned:
        rel_sub = entry.arcname[len("workspace/") :]
        try:
            target = ensure_contained_path(dest, dest / rel_sub)
        except ValueError as exc:
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(str(exc),),
            )
        if os.path.lexists(target):
            conflicts.append(rel_sub)
        target_pairs.append((target, rel_sub, member_bytes[entry.arcname]))

    if conflicts:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            files_planned=tuple(planned),
            conflicts=tuple(conflicts),
            errors=(f"Import aborted: {len(conflicts)} destination conflict(s) exist (no files overwritten).",),
        )

    if dry_run:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=True,
            files_planned=tuple(planned),
            files_written=0,
        )

    dest_created = False
    if dest.exists():
        if not dest.is_dir() or not os.access(dest, os.W_OK | os.X_OK):
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=False,
                files_planned=tuple(planned),
                errors=(f"Destination directory is not writable: {dest}",),
            )
    else:
        try:
            dest.mkdir(parents=True, exist_ok=True)
            dest_created = True
        except OSError as exc:
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=False,
                files_planned=tuple(planned),
                errors=(f"Could not create destination directory {dest}: {exc}",),
            )

    staging_dir = Path(tempfile.mkdtemp(prefix=".ctf_import_tmp_", dir=str(dest)))
    created_files: List[Path] = []
    created_dirs: List[Path] = []
    try:
        staged_sources: List[Tuple[Path, Path]] = []
        for target, rel_sub, payload in target_pairs:
            staged_file = staging_dir / rel_sub
            staged_file.parent.mkdir(parents=True, exist_ok=True)
            staged_file.write_bytes(payload)
            staged_sources.append((staged_file, target))

        for staged_file, target in staged_sources:
            for parent in reversed(target.parent.relative_to(dest).parents):
                cand = dest / parent
                if cand != dest and not cand.exists():
                    cand.mkdir(exist_ok=True)
                    created_dirs.append(cand)
            if not target.parent.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                created_dirs.append(target.parent)
            os.replace(staged_file, target)
            created_files.append(target)
    except BaseException as exc:
        for fpath in reversed(created_files):
            try:
                if fpath.exists():
                    fpath.unlink()
            except OSError:
                pass
        for dpath in reversed(created_dirs):
            try:
                if dpath.exists() and not any(dpath.iterdir()):
                    dpath.rmdir()
            except OSError:
                pass
        if dest_created:
            try:
                if dest.exists() and not any(p for p in dest.iterdir() if p != staging_dir):
                    shutil.rmtree(staging_dir, ignore_errors=True)
                    dest.rmdir()
            except OSError:
                pass
        shutil.rmtree(staging_dir, ignore_errors=True)
        if isinstance(exc, KeyboardInterrupt):
            raise
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=False,
            files_planned=tuple(planned),
            errors=(f"Import failed and rolled back cleanly: {exc}",),
        )
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)

    return WorkspaceImportResult(
        bundle_path=bundle,
        destination_root=dest,
        format_version=PORTABILITY_FORMAT_VERSION,
        dry_run=False,
        files_planned=tuple(planned),
        files_written=len(created_files),
    )
