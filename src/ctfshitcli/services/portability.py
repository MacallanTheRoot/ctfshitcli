"""Positive-inclusion local workspace export and validated staged import (``T7.6``).

Note: ``tarfile`` is imported lazily inside export/import functions to preserve
the CLI startup import-isolation contract.
"""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import re
import stat
import tempfile
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Callable, Collection, Dict, Iterator, List, Optional, Set, Tuple, cast
from urllib.parse import urlsplit, urlunsplit

from dotenv import dotenv_values
from dotenv.parser import parse_stream
from dotenv.variables import parse_variables

from ctfshitcli import __version__
from ctfshitcli.config_validators import (
    MAX_ENV_FILE_BYTES,
    MAX_WORKSPACE_CONFIG_BYTES,
    validate_ctf_url_value,
    validate_discord_include_flag_value,
)
from ctfshitcli.models import (
    BundleFileEntry,
    PortabilityLimits,
    WorkspaceExportResult,
    WorkspaceImportResult,
)
from ctfshitcli.security import (
    REDACTED_PLACEHOLDER,
    ensure_contained_path,
    open_private_temp_file_at_fd,
    read_safe_json_at_fd,
    read_safe_json_file,
    redact_text,
    sanitize_url,
    strip_control_chars,
    supports_dir_fd,
)
from ctfshitcli.services.profiles import get_default_profiles_path
from ctfshitcli.workspace_manager import (
    CHALLENGE_META_FILENAME,
    MAX_META_JSON_BYTES,
    PORTABLE_EVENT_ORIGIN_KEY,
    WORKSPACE_CONFIG_FILENAME,
    portable_event_matches,
)

__all__ = [
    "PORTABILITY_FORMAT_VERSION",
    "DOCUMENT_REDACTION_WARNING",
    "export_workspace_bundle",
    "import_workspace_bundle",
]

PORTABILITY_FORMAT_VERSION = "1.0"
_MAX_EVENT_DESTINATION_ENTRIES = 50_000
_DISCORD_FLAG_ENV_KEY = "DISCORD_INCLUDE_FLAG"
_EXPORT_CREDENTIAL_ENV_KEYS = frozenset({"CTF_TOKEN", "DISCORD_WEBHOOK_URL", "LLM_API_KEY"})
_MAX_EXPORT_REDACTION_WORK = 512 * 1024 * 1024
_IMPORT_SUPPORTS_DIR_FD = (
    supports_dir_fd()
    and os.link in os.supports_dir_fd
    and os.rmdir in os.supports_dir_fd
    and os.listdir in os.supports_fd
)
DOCUMENT_REDACTION_WARNING = (
    "Known patterns and workspace secrets were masked. "
    "Inspect included metadata and Markdown before sharing the bundle."
)
_ALLOWED_DOC_FILENAMES = frozenset({"readme.md", "notes.md", "writeup.md", "solution.md"})
_ATTEMPT_HISTORY_FILENAME = "attempts.json"
_PROTECTED_EXPORT_FILENAMES = _ALLOWED_DOC_FILENAMES | {
    WORKSPACE_CONFIG_FILENAME, CHALLENGE_META_FILENAME, "ctf_cache.db", "ctf_cache.db-wal",
    "ctf_cache.db-shm", "ctf_cache.db-journal", _ATTEMPT_HISTORY_FILENAME, "flag.txt", "flags.csv",
    "ctf_client.log",
}
_ALLOWED_CONFIG_KEYS = frozenset(
    {"ctf_name", "event_name", "ctf_url", "event_origin", "flat", "version", "created_at", "discord_include_flag"}
)
_SECRET_KEY_TOKENS = ("flag", "token", "password", "secret", "session", "cookie", "api_key", "credential")
_SHORT_ANSWER_START_RE = re.compile(r"\[REDACTED\]|(?<!\w)\S")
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


def _read_bounded_regular_file(
    path: Path, *, max_bytes: int, dir_fd: Optional[int] = None
) -> Tuple[bytes, bool]:
    """Read a regular non-symlink/non-hardlink file up to ``max_bytes`` without full allocation.

    Returns ``(data, exceeded_limit)``. Raises ``ValueError`` for symlinks,
    hardlinks, or non-regular files, and ``OSError`` on I/O errors.
    """
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    if o_nofollow:
        try:
            fd = os.open(path if dir_fd is None else path.name, os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=dir_fd)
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


def _collect_secret_strings_from_obj(obj: Any, out: Set[str]) -> None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            if not isinstance(key, str):
                continue
            low = key.lower()
            if any(tok in low for tok in _SECRET_KEY_TOKENS) or low in (
                "ctf_token",
                "llm_api_key",
                "discord_webhook_url",
                "webhook",
            ):
                if isinstance(val, str) and val.strip():
                    out.add(val.strip())
            elif isinstance(val, (dict, list)):
                _collect_secret_strings_from_obj(val, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_secret_strings_from_obj(item, out)


def _resolve_export_env_values(text: str, keys: Set[str]) -> Dict[str, Optional[str]]:
    """Resolve selected final assignments with dotenv precedence and a finite expansion budget."""
    bindings: List[Tuple[str, Optional[str]]] = []
    last_selected = 0
    for binding in parse_stream(io.StringIO(text)):
        if binding.key is not None:
            bindings.append((binding.key, binding.value))
            if binding.key in keys:
                last_selected = len(bindings)

    settings: Dict[str, Optional[str]] = dict(os.environ)
    remaining = MAX_ENV_FILE_BYTES
    for key, raw in bindings[:last_selected]:
        if raw is None:
            settings[key] = None
            continue
        parts: List[str] = []
        for atom in parse_variables(raw):
            part = atom.resolve(settings)
            remaining -= len(part)
            if remaining < 0:
                raise ValueError(f"Expanded .env values exceed the limit of {MAX_ENV_FILE_BYTES} characters.")
            parts.append(part)
        settings[key] = "".join(parts)
    return {key: settings.get(key) for key in keys}


def _collect_export_env_settings(
    env_file: Path, *, dir_fd: Optional[int] = None, workspace_opt_out: bool = False,
    collect_legacy_origin: bool = False, warnings: List[str],
) -> Tuple[Set[str], bool, Optional[str]]:
    values: Dict[str, Optional[str]] = {}
    text = ""
    if os.path.lexists(env_file):
        try:
            raw_bytes, exceeded = _read_bounded_regular_file(
                env_file, max_bytes=MAX_ENV_FILE_BYTES, dir_fd=dir_fd
            )
            if exceeded:
                raise ValueError("Source .env exceeds the configuration file size limit.")
            text = raw_bytes.decode("utf-8")
            values = dotenv_values(stream=io.StringIO(text), interpolate=False)
        except (OSError, ValueError) as exc:
            if not workspace_opt_out:
                raise ValueError(
                    "Source .env could not be read safely. Set discord_include_flag=false in the workspace configuration "
                    "to preserve the privacy preference without reading the excluded file."
                ) from exc
            warnings.append("Source .env was excluded and its values could not contribute to masking.")
    secrets = {
        value.strip()
        for key, value in values.items()
        if value and value.strip()
        and (len(value.strip()) >= 4 or any(part in key.lower() for part in _SECRET_KEY_TOKENS))
    }
    policy_keys = _EXPORT_CREDENTIAL_ENV_KEYS | {_DISCORD_FLAG_ENV_KEY}
    if collect_legacy_origin and "CTF_URL" in values:
        policy_keys |= {"CTF_URL"}
    effective = {key: values.get(key, os.getenv(key)) for key in policy_keys}
    interpolated = {key for key in policy_keys if "${" in (values.get(key) or "")}
    if interpolated:
        effective.update(_resolve_export_env_values(text, interpolated))
    for key in _EXPORT_CREDENTIAL_ENV_KEYS:
        value = effective[key]
        if value and value.strip():
            secrets.add(value.strip())
    flag_setting = effective[_DISCORD_FLAG_ENV_KEY]
    try:
        omit_discord_flag = flag_setting is not None and not validate_discord_include_flag_value(flag_setting)
    except ValueError:
        omit_discord_flag = False
    origin = None
    legacy_url = effective.get("CTF_URL")
    if legacy_url:
        try:
            origin = _portable_ctf_url(legacy_url)
        except ValueError:
            warnings.append("Source .env CTF_URL could not establish a portable event origin.")
    return secrets, omit_discord_flag, origin


class _RedactionWorkLimitError(ValueError):
    pass


@dataclass
class _ExportRedactionBudget:
    remaining: int

    def check_secrets(self, secrets: Collection[str]) -> None:
        if len(secrets) > 4096 or sum(map(len, secrets)) > 2 * MAX_ENV_FILE_BYTES:
            raise _RedactionWorkLimitError("Export exceeds the workspace redaction work limit.")

    def consume(self, work: int) -> None:
        self.remaining -= work
        if self.remaining < 0:
            raise _RedactionWorkLimitError("Export exceeds the workspace redaction work limit.")


def _normalize_export_secrets(
    values: Set[str], budget: _ExportRedactionBudget, *, preserve_whitespace: bool = False,
) -> Set[str]:
    budget.consume(sum(map(len, values)))
    normalized = values | {strip_control_chars(value) for value in values}
    if preserve_whitespace:
        budget.consume(sum(map(len, values)))
        normalized.update(strip_control_chars(value, preserve_whitespace=True) for value in values)
    normalized.discard("")
    budget.check_secrets(normalized)
    return normalized


def _redact_portable_text(
    text: str, *, extra_secrets: Collection[str], preserve_whitespace: bool = False,
    budget: Optional[_ExportRedactionBudget] = None,
) -> str:
    consume_work = budget.consume if budget is not None else None
    if consume_work is not None:
        consume_work(len(text) + len(extra_secrets))
    long_secrets = {value for value in extra_secrets if len(value) >= 4}
    short = {value for value in extra_secrets if 0 < len(value) < 4}
    raw = _mask_short_answers(redact_text(text, extra_secrets=long_secrets, consume_work=consume_work), short)
    cleaned = strip_control_chars(raw, preserve_whitespace=preserve_whitespace)
    if cleaned == raw:
        return raw
    if consume_work is not None:
        consume_work(len(cleaned))
    return _mask_short_answers(redact_text(cleaned, extra_secrets=long_secrets, consume_work=consume_work), short)


def _mask_short_answers(text: str, answers: Set[str]) -> str:
    """Mask whole answers using at most three literal lookups per candidate."""
    if not answers:
        return text
    starters = {value[0] for value in answers}
    segments: List[str] = []
    cursor = 0
    for match in _SHORT_ANSWER_START_RE.finditer(text):
        start = match.start()
        if start < cursor or match.group() not in starters:
            continue
        for size in (3, 2, 1):
            end = start + size
            if end > len(text) or text[start:end] not in answers:
                continue
            if end < len(text) and (text[end].isalnum() or text[end] == "_"):
                continue
            segments.extend((text[cursor:start], REDACTED_PLACEHOLDER))
            cursor = end
            break
    segments.append(text[cursor:])
    return "".join(segments)


def _publish_file_no_replace(
    src: Path,
    dst: Path,
    *,
    src_dir_fd: Optional[int] = None,
    dst_dir_fd: Optional[int] = None,
) -> None:
    """Make the complete staged file visible only if the destination is absent."""
    if src_dir_fd is None and dst_dir_fd is None:
        os.link(src, dst)
    else:
        os.link(
            src.name, dst.name, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, follow_symlinks=False
        )


def _same_directory(path: Path, identity: os.stat_result) -> bool:
    try:
        return os.path.samestat(identity, path.stat())
    except OSError:
        return False


class _BoundedArchiveReader:
    """Cap bytes delivered to gzip or tarfile, including metadata and padding."""

    def __init__(self, read: Callable[[int], bytes], limit: int, label: str) -> None:
        self.read_source = read
        self.remaining = limit
        self.label = label

    def read(self, size: int) -> bytes:
        available = self.remaining + 1
        data = self.read_source(available if size < 0 else min(size, available))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError(f"Bundle exceeds {self.label} size limit.")
        return data


def _without_legacy_url_placeholder(value: str) -> str:
    scheme, delimiter, authority = value.partition("://")
    placeholder = f"{REDACTED_PLACEHOLDER}@"
    if delimiter and authority.startswith(placeholder):
        return f"{scheme}{delimiter}{authority[len(placeholder):]}"
    return value


def _portable_ctf_url(value: Any, *, keep_legacy_path: bool = False) -> str:
    """Validate an event URL and remove credentials from the portable copy."""
    if not isinstance(value, str):
        raise ValueError("CTF URL must be a string")
    origin = validate_ctf_url_value(value)
    parsed = urlsplit(value.strip() if keep_legacy_path else origin)
    host = parsed.netloc.rsplit("@", 1)[-1]
    return sanitize_url(urlunsplit((parsed.scheme, host, parsed.path, parsed.query, parsed.fragment)))


def _sanitize_config_payload(
    raw: Any, *, extra_secrets: Collection[str] = (), keep_legacy_path: bool = False, omit_discord_flag: bool = False,
    budget: Optional[_ExportRedactionBudget] = None,
) -> bytes:
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid {WORKSPACE_CONFIG_FILENAME}: expected JSON object.")
    cleaned: Dict[str, Any] = {}
    for key in sorted(_ALLOWED_CONFIG_KEYS):
        if key not in raw or raw[key] is None:
            continue
        val = raw[key]
        if key == "ctf_url":
            cleaned[key] = _portable_ctf_url(val, keep_legacy_path=keep_legacy_path)
        elif key == "discord_include_flag":
            if not validate_discord_include_flag_value(val):
                cleaned[key] = False
        elif key == "event_origin" and isinstance(val, str):
            cleaned[key] = _redact_portable_text(sanitize_url(val), extra_secrets=extra_secrets, budget=budget)
        elif isinstance(val, str):
            cleaned[key] = _redact_portable_text(val, extra_secrets=extra_secrets, budget=budget)
        elif isinstance(val, (bool, int)):
            cleaned[key] = val
    if omit_discord_flag:
        cleaned["discord_include_flag"] = False
    return (json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _sanitize_challenge_meta_payload(
    raw: Any, *, extra_secrets: Collection[str] = (), budget: Optional[_ExportRedactionBudget] = None,
    legacy_origin: Optional[str] = None,
) -> bytes:
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid {CHALLENGE_META_FILENAME}: expected JSON object.")
    cleaned: Dict[str, Any] = {}
    for key, val in sorted(raw.items()):
        if not isinstance(key, str):
            continue
        low = key.lower()
        if any(tok in low for tok in _SECRET_KEY_TOKENS):
            continue
        if key == PORTABLE_EVENT_ORIGIN_KEY and legacy_origin is not None:
            continue
        if isinstance(val, str):
            cleaned[key] = _redact_portable_text(val, extra_secrets=extra_secrets, budget=budget)
        elif isinstance(val, (bool, int, float)) or val is None:
            cleaned[key] = val
        elif isinstance(val, list):
            safe_list: List[Any] = []
            for item in val:
                if isinstance(item, str):
                    safe_list.append(_redact_portable_text(item, extra_secrets=extra_secrets, budget=budget))
                elif isinstance(item, (bool, int, float)) or item is None:
                    safe_list.append(item)
            cleaned[key] = safe_list
    if legacy_origin is not None:
        # The inferred workspace URL supplies event configuration only. A matching existing marker may retain it.
        verified = PORTABLE_EVENT_ORIGIN_KEY in raw and portable_event_matches(raw, legacy_origin)
        cleaned[PORTABLE_EVENT_ORIGIN_KEY] = legacy_origin if verified else None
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


@contextmanager
def _export_source_parent(
    parent: Path, root: Path, expected: Dict[Path, os.stat_result]
) -> Iterator[Optional[int]]:
    if supports_dir_fd():
        with _open_verified_directory(parent, expected, workspace_boundary=root) as fd:
            yield fd
        return

    def verify() -> None:
        current = parent
        while True:
            actual = current.lstat()
            if not stat.S_ISDIR(actual.st_mode) or not os.path.samestat(expected[current], actual):
                raise ValueError(f"Export source directory changed: {current}")
            if current == root:
                return
            _require_no_nested_workspace(current)
            current = current.parent

    verify()
    yield None
    verify()


def _read_export_json(path: Path, root: Path, expected: Dict[Path, os.stat_result], max_bytes: int) -> Any:
    with _export_source_parent(path.parent, root, expected) as fd:
        if fd is None:
            return read_safe_json_file(path, max_bytes=max_bytes, reject_hardlinks=True)
        return read_safe_json_at_fd(fd, path.name, max_bytes=max_bytes, reject_hardlinks=True)


def export_workspace_bundle(
    workspace_root: Path,
    output_path: Path,
    *,
    dry_run: bool = False,
    overwrite: bool = False,
    limits: Optional[PortabilityLimits] = None,
) -> WorkspaceExportResult:
    """Export selected workspace metadata and documentation to a versioned bundle."""
    active_limits = limits or PortabilityLimits()
    root = Path(workspace_root)
    out_file = Path(output_path)

    try:
        source_identity = root.lstat()
        if not stat.S_ISDIR(source_identity.st_mode):
            raise NotADirectoryError(root)
        source_root = root.resolve(strict=True)
        if not _same_directory(source_root, source_identity):
            raise ValueError(f"Workspace directory changed: {root}")
    except (OSError, RuntimeError, ValueError):
        return WorkspaceExportResult(
            bundle_path=out_file,
            workspace_root=root,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=(f"Workspace directory not found or unsafe: {root}",),
        )

    parent_identity: Optional[os.stat_result] = None
    if not dry_run:
        output_name = out_file.name.lower().rstrip(" .")
        if (
            output_name in _PROTECTED_EXPORT_FILENAMES
            or output_name.startswith(".env.")
            or output_name.endswith(".env")
        ):
            return WorkspaceExportResult(
                bundle_path=out_file,
                workspace_root=root,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=False,
                errors=(f"Refusing to overwrite protected workspace file: {out_file}",),
            )
        if os.path.lexists(out_file):
            if os.path.islink(out_file) or not overwrite:
                return WorkspaceExportResult(
                    bundle_path=out_file,
                    workspace_root=root,
                    format_version=PORTABILITY_FORMAT_VERSION,
                    dry_run=dry_run,
                    errors=(f"Output bundle already exists (use --overwrite): {out_file}",),
                )
        try:
            parent_identity = out_file.parent.stat()
            if not stat.S_ISDIR(parent_identity.st_mode):
                raise NotADirectoryError(out_file.parent)
        except OSError:
            return WorkspaceExportResult(
                bundle_path=out_file,
                workspace_root=root,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(f"Output parent directory does not exist: {out_file.parent}",),
            )
        try:
            registry_path = get_default_profiles_path()
        except ValueError:
            # An invalid registry location cannot be selected through profiles.
            registry_path = None
        try:
            if registry_path is not None and out_file.resolve() == registry_path.resolve():
                return WorkspaceExportResult(
                    bundle_path=out_file,
                    workspace_root=root,
                    format_version=PORTABILITY_FORMAT_VERSION,
                    dry_run=False,
                    errors=(f"Refusing to overwrite protected profiles registry: {out_file}",),
                )
        except (OSError, RuntimeError, ValueError):
            return WorkspaceExportResult(
                bundle_path=out_file,
                workspace_root=root,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=False,
                errors=(f"Could not verify output destination: {out_file}",),
            )
        if overwrite and not output_name.endswith((".tar.gz", ".tgz")):
            return WorkspaceExportResult(
                bundle_path=out_file,
                workspace_root=root,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=False,
                errors=(f"Overwrite requires a .tar.gz or .tgz bundle destination: {out_file}",),
            )

    staged_items: List[Tuple[BundleFileEntry, bytes]] = []
    warnings: List[str] = []
    skipped_entries = 0
    total_bytes = 0
    source_directories = {source_root: source_identity}
    budget = _ExportRedactionBudget(_MAX_EXPORT_REDACTION_WORK)

    def _failed(message: str) -> WorkspaceExportResult:
        return WorkspaceExportResult(
            bundle_path=out_file, workspace_root=root, format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run, skipped_entries=skipped_entries, warnings=tuple(warnings), errors=(message,),
        )

    cfg_path = source_root / WORKSPACE_CONFIG_FILENAME
    raw_cfg = None
    workspace_opt_out = False
    if os.path.lexists(cfg_path):
        if _is_safe_regular_file(cfg_path):
            try:
                raw_cfg = _read_export_json(
                    cfg_path, source_root, source_directories,
                    min(active_limits.max_file_bytes, MAX_WORKSPACE_CONFIG_BYTES),
                )
                if not isinstance(raw_cfg, dict):
                    raise ValueError(f"Invalid {WORKSPACE_CONFIG_FILENAME}: expected JSON object.")
                setting = raw_cfg.get("discord_include_flag")
                workspace_opt_out = setting is not None and not validate_discord_include_flag_value(setting)
            except (OSError, ValueError, RecursionError) as exc:
                return _failed(f"Failed to read {WORKSPACE_CONFIG_FILENAME}: {exc}")
        else:
            skipped_entries += 1
            warnings.append(f"Skipped unsafe {WORKSPACE_CONFIG_FILENAME}.")

    try:
        with _export_source_parent(source_root, source_root, source_directories) as source_fd:
            extra_secrets, omit_discord_flag, legacy_origin = _collect_export_env_settings(
                source_root / ".env", dir_fd=source_fd, workspace_opt_out=workspace_opt_out,
                collect_legacy_origin=raw_cfg is not None and "ctf_url" not in raw_cfg, warnings=warnings,
            )
    except (OSError, ValueError) as exc:
        return _failed(f"Cannot verify export source: {exc}")
    try:
        budget.check_secrets(extra_secrets)
    except _RedactionWorkLimitError as exc:
        return _failed(str(exc))
    if omit_discord_flag and raw_cfg is None:
        return _failed("Add discord_include_flag=false to the source workspace configuration before exporting the opt-out.")
    pending_docs: List[Tuple[Path, str]] = []

    def _add_entry(rel_posix: str, data: bytes, kind: str) -> Optional[str]:
        nonlocal total_bytes
        arcname = f"workspace/{rel_posix}"
        try:
            _validate_archive_member_path(arcname, max_path_len=active_limits.max_path_len)
            arcname.encode("utf-8")
        except ValueError:
            return f"Unsupported workspace bundle path: {arcname!r}"
        if len(staged_items) >= active_limits.max_files:
            return f"Export exceeds maximum file count limit ({active_limits.max_files})."
        max_bytes = active_limits.max_file_bytes
        if kind == "config":
            max_bytes = min(max_bytes, MAX_WORKSPACE_CONFIG_BYTES)
        elif kind == "challenge_meta":
            max_bytes = min(max_bytes, MAX_META_JSON_BYTES)
        if len(data) > max_bytes:
            return f"File exceeds size limit ({len(data)} > {max_bytes}): {rel_posix}"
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

    if raw_cfg is not None:
        try:
            _collect_secret_strings_from_obj(raw_cfg, extra_secrets)
            config_secrets = _normalize_export_secrets(extra_secrets, budget)
            cfg_payload = {**raw_cfg, "ctf_url": legacy_origin} if legacy_origin is not None else raw_cfg
            cfg_bytes = _sanitize_config_payload(
                cfg_payload, extra_secrets=config_secrets, omit_discord_flag=omit_discord_flag, budget=budget,
            )
        except (ValueError, RecursionError) as exc:
            return _failed(f"Failed to read {WORKSPACE_CONFIG_FILENAME}: {exc}")
        err = _add_entry(WORKSPACE_CONFIG_FILENAME, cfg_bytes, "config")
        if err:
            return _failed(err)

    for cur_root, dirs, files in os.walk(source_root, topdown=True, followlinks=False):
        cur_path = Path(cur_root)
        is_root = cur_path == source_root
        if not _same_directory(cur_path, source_directories[cur_path]):
            dirs.clear()
            skipped_entries += 1
            warnings.append(f"Skipped changed export directory: {cur_path.relative_to(source_root)}")
            continue
        if not is_root and os.path.lexists(cur_path / WORKSPACE_CONFIG_FILENAME):
            dirs.clear()
            skipped_entries += 1
            continue
        kept_dirs: List[str] = []
        for d in sorted(dirs):
            d_path = cur_path / d
            if d in (".git", "__pycache__") or d.startswith("."):
                skipped_entries += 1
                continue
            try:
                directory_stat = d_path.lstat()
                if not stat.S_ISDIR(directory_stat.st_mode):
                    raise NotADirectoryError(d_path)
            except OSError:
                skipped_entries += 1
                continue
            source_directories[d_path] = directory_stat
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fname in sorted(files):
            fpath = cur_path / fname
            if is_root and fname == WORKSPACE_CONFIG_FILENAME:
                continue
            if not _is_safe_regular_file(fpath):
                skipped_entries += 1
                continue

            rel_posix = fpath.relative_to(source_root).as_posix()
            if fname == CHALLENGE_META_FILENAME:
                try:
                    raw_meta = _read_export_json(
                        fpath, source_root, source_directories,
                        min(active_limits.max_file_bytes, MAX_META_JSON_BYTES),
                    )
                    local_secrets: Set[str] = set()
                    _collect_secret_strings_from_obj(raw_meta, local_secrets)
                    extra_secrets.update(local_secrets)
                    budget.check_secrets(extra_secrets)
                    meta_secrets = _normalize_export_secrets(local_secrets, budget)
                    meta_bytes = _sanitize_challenge_meta_payload(
                        raw_meta, extra_secrets=meta_secrets, budget=budget, legacy_origin=legacy_origin,
                    )
                except _RedactionWorkLimitError as exc:
                    return _failed(str(exc))
                except (OSError, ValueError, RecursionError) as exc:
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
                pending_docs.append((fpath, rel_posix))
            else:
                skipped_entries += 1

    if extra_secrets and staged_items:
        # Apply secrets from all discovered metadata to the already bounded JSON entries.
        pending_metadata, staged_items = staged_items, []
        total_bytes = 0
        try:
            metadata_secrets = _normalize_export_secrets(extra_secrets, budget)
        except _RedactionWorkLimitError as exc:
            return _failed(str(exc))
        for entry, content in pending_metadata:
            try:
                payload = json.loads(content)
                if entry.kind == "config":
                    safe_bytes = _sanitize_config_payload(payload, extra_secrets=metadata_secrets, budget=budget)
                else:
                    safe_bytes = _sanitize_challenge_meta_payload(
                        payload, extra_secrets=metadata_secrets, budget=budget, legacy_origin=legacy_origin,
                    )
            except _RedactionWorkLimitError as exc:
                return _failed(str(exc))
            err = _add_entry(entry.arcname[len("workspace/") :], safe_bytes, entry.kind)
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
        pending_metadata.clear()

    try:
        doc_secrets = _normalize_export_secrets(extra_secrets, budget, preserve_whitespace=True) if pending_docs else set()
    except _RedactionWorkLimitError as exc:
        return _failed(str(exc))

    for fpath, rel_posix in pending_docs:
        try:
            with _export_source_parent(fpath.parent, source_root, source_directories) as source_fd:
                raw_bytes, exceeded = _read_bounded_regular_file(
                    fpath, max_bytes=active_limits.max_file_bytes, dir_fd=source_fd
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
        try:
            safe_bytes = _redact_portable_text(
                text, extra_secrets=doc_secrets, preserve_whitespace=True, budget=budget,
            ).encode("utf-8")
        except _RedactionWorkLimitError as exc:
            return _failed(str(exc))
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

    if staged_items:
        warnings.append(DOCUMENT_REDACTION_WARNING)

    import tarfile

    entries = tuple(entry for entry, _ in staged_items)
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
    manifest_cap = min(active_limits.max_manifest_bytes, active_limits.max_file_bytes)
    if len(manifest_bytes) > manifest_cap:
        return WorkspaceExportResult(
            bundle_path=out_file,
            workspace_root=root,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            skipped_entries=skipped_entries,
            warnings=tuple(warnings),
            errors=(f"Generated manifest exceeds size limit ({len(manifest_bytes)} > {manifest_cap}).",),
        )

    tar_items = [(tarfile.TarInfo("manifest.json"), manifest_bytes)]
    tar_items.extend((tarfile.TarInfo(entry.arcname), data) for entry, data in staged_items)
    tar_entry_count = 0
    for info, data in tar_items:
        info.size = len(data)
        info.mode = 0o644
        # The PAX writer adds one extension record when a pathname needs one.
        tar_entry_count += 1 + (len(info.tobuf(format=tarfile.PAX_FORMAT)) > tarfile.BLOCKSIZE)
    if tar_entry_count > active_limits.max_tar_entries:
        return WorkspaceExportResult(
            bundle_path=out_file,
            workspace_root=root,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            skipped_entries=skipped_entries,
            warnings=tuple(warnings),
            errors=(f"Generated archive exceeds tar entry metadata limit ({active_limits.max_tar_entries}).",),
        )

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

    assert parent_identity is not None
    errors: List[str] = []
    tmp_path: Optional[Path] = None
    tmp_target: Optional[Path] = None
    identity: Optional[os.stat_result] = None
    parent_fd: Optional[int] = None
    published = False
    with ExitStack() as handles:
        try:
            if supports_dir_fd() and (overwrite or os.link in os.supports_dir_fd):
                parent_fd = handles.enter_context(_open_verified_directory(out_file.parent.resolve(strict=True), {}))
                if not os.path.samestat(parent_identity, os.fstat(parent_fd)):
                    raise ValueError(f"Output parent directory changed: {out_file.parent}")
                tmp_fd, tmp_name = open_private_temp_file_at_fd(
                    parent_fd, prefix=".ctf_bundle_", suffix=".tar.gz"
                )
                tmp_path = out_file.parent / tmp_name
                tmp_target = Path(tmp_name)
                destination = Path(out_file.name)
            else:
                tmp_fd, tmp_name = tempfile.mkstemp(prefix=".ctf_bundle_", suffix=".tar.gz", dir=out_file.parent)
                tmp_path = tmp_target = Path(tmp_name)
                destination = out_file

            with os.fdopen(tmp_fd, "wb") as handle:
                identity = os.fstat(handle.fileno())
                with tarfile.open(fileobj=handle, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
                    for info, data in tar_items:
                        tf.addfile(info, io.BytesIO(data))
                handle.flush()
                archive_size = os.fstat(handle.fileno()).st_size
                if archive_size > active_limits.max_archive_bytes:
                    raise ValueError(
                        f"Generated archive exceeds size limit ({archive_size} > {active_limits.max_archive_bytes})."
                    )
                os.fsync(handle.fileno())

            if not _same_directory(out_file.parent, parent_identity):
                raise ValueError(f"Output parent directory changed: {out_file.parent}")
            stage = os.stat(tmp_target, dir_fd=parent_fd, follow_symlinks=False)
            if not os.path.samestat(identity, stage) or stage.st_nlink != 1:
                raise ValueError(f"Staged bundle changed before publication: {tmp_path}")
            if overwrite:
                os.replace(tmp_target, destination, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                tmp_target = None
            else:
                _publish_file_no_replace(tmp_target, destination, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            published = True
        except FileExistsError:
            errors.append(f"Output bundle already exists (use --overwrite): {out_file}")
        except Exception as exc:
            errors.append(f"Failed to write bundle: {exc}")
        finally:
            if tmp_target is not None and identity is None:
                errors.append(f"Staging identity could not be verified. A temporary file may remain at {tmp_path}.")
            elif tmp_target is not None and identity is not None:
                try:
                    stage = os.stat(tmp_target, dir_fd=parent_fd, follow_symlinks=False)
                    if not os.path.samestat(identity, stage):
                        raise ValueError("Staged path no longer refers to the original file.")
                    os.unlink(tmp_target, dir_fd=parent_fd)
                except FileNotFoundError:
                    if parent_fd is None:
                        errors.append(f"Could not confirm removal of staged bundle at {tmp_path}.")
                except (OSError, ValueError) as exc:
                    if published:
                        errors.append(f"Export left linked files at {out_file} and {tmp_path}: {exc}")
                    else:
                        errors.append(f"Could not remove staged bundle at {tmp_path}: {exc}")

    if published:
        if not _same_directory(out_file.parent, parent_identity):
            errors.append(
                "Bundle was published, but its output directory moved. "
                f"The bundle is no longer accessible at {out_file}."
            )
        else:
            try:
                current = out_file.lstat()
                if (
                    identity is None or not os.path.samestat(identity, current)
                    or not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                ):
                    raise ValueError("Destination no longer refers to the original private archive.")
            except (OSError, ValueError) as exc:
                errors.append(f"Could not verify published bundle at {out_file}: {exc}")
    if errors:
        return WorkspaceExportResult(
            bundle_path=out_file,
            workspace_root=root,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=False,
            warnings=tuple(warnings),
            errors=tuple(errors),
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



@contextmanager
def _open_verified_directory(
    path: Path,
    expected: Dict[Path, os.stat_result],
    created: Optional[Dict[Path, Optional[os.stat_result]]] = None,
    *,
    workspace_boundary: Optional[Path] = None,
) -> Iterator[int]:
    """Walk a resolved absolute path without reopening its members by name."""
    search = getattr(os, "O_SEARCH", getattr(os, "O_PATH", os.O_RDONLY))
    flags = search | os.O_DIRECTORY | os.O_NOFOLLOW
    current = Path(path.anchor)
    fd = os.open(current, flags)
    try:
        for part in path.parts[1:]:
            current /= part
            if created is not None and current not in expected:
                try:
                    os.mkdir(part, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    created[current] = None
                    identity = os.stat(part, dir_fd=fd, follow_symlinks=False)
                    created[current] = expected[current] = identity
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            actual = os.fstat(fd)
            if current in expected and not os.path.samestat(expected[current], actual):
                raise ValueError(f"Import directory changed since planning: {current}")
            expected[current] = actual
            if workspace_boundary is not None and workspace_boundary in current.parents:
                _require_no_nested_workspace(current, dir_fd=fd)
        yield fd
    finally:
        os.close(fd)


def _has_marker(directory: Path, name: str, *, dir_fd: Optional[int] = None) -> bool:
    marker = directory / name if dir_fd is None else Path(name)
    try:
        os.stat(marker, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _require_no_nested_workspace(directory: Path, *, dir_fd: Optional[int] = None) -> None:
    if _has_marker(directory, WORKSPACE_CONFIG_FILENAME, dir_fd=dir_fd):
        raise ValueError(f"Path crosses a nested workspace boundary: {directory}")


def _verify_import_event_boundary(
    destination: Path, *, installs_config: bool, installs_challenges: bool, has_event_url: bool
) -> None:
    if (installs_config or installs_challenges) and any(
        _has_marker(parent, WORKSPACE_CONFIG_FILENAME) for parent in destination.parents
    ):
        raise ValueError(f"Import would inherit or create a workspace inside another workspace: {destination}")
    if installs_challenges and not installs_config and _has_marker(destination, WORKSPACE_CONFIG_FILENAME):
        raise ValueError(f"Import cannot bind metadata-only challenge entries to the existing event: {destination}")
    if installs_challenges and not has_event_url and _has_marker(destination, ".env"):
        raise ValueError(f"Import cannot verify the challenge event against the destination environment: {destination}")


def _check_event_config_destination(
    destination: Path,
    *,
    allowed: Dict[Path, os.stat_result],
    staging: Optional[Tuple[Path, os.stat_result]] = None,
    reserved_entries: int = 0,
) -> None:
    """Refuse to put existing challenge state under a newly imported event."""
    scan_limit_error = "Import destination is too large to verify existing challenge state."
    remaining = _MAX_EVENT_DESTINATION_ENTRIES - reserved_entries
    if remaining < 0:
        raise ValueError(scan_limit_error)
    try:
        destination.lstat()
    except FileNotFoundError:
        if staging is None:
            return
        raise
    pending = [destination]
    staging_verified = staging is None
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                path = Path(entry.path)
                if staging is not None and path == staging[0]:
                    if not os.path.samestat(staging[1], entry.stat(follow_symlinks=False)):
                        raise ValueError("Import staging directory changed before event configuration publication.")
                    staging_verified = True
                    continue
                remaining -= 1
                if remaining < 0:
                    raise ValueError(scan_limit_error)
                if entry.is_symlink():
                    raise ValueError(f"Cannot verify event ownership through destination symlink: {path}")
                is_directory = entry.is_dir(follow_symlinks=False)
                if entry.name.lower() == _ATTEMPT_HISTORY_FILENAME and not is_directory:
                    raise ValueError(f"Destination already contains unverified attempt history: {path}")
                if entry.name.lower() == CHALLENGE_META_FILENAME:
                    identity = allowed.get(path)
                    if identity is None or not os.path.samestat(identity, entry.stat(follow_symlinks=False)):
                        raise ValueError(f"Destination already contains unverified challenge metadata: {path}")
                if is_directory:
                    pending.append(path)
    if not staging_verified:
        raise ValueError("Import staging directory disappeared before event configuration publication.")


def _write_import_file(directory: int, name: str, data: bytes, *, mode: int = 0o600) -> os.stat_result:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(name, flags, mode, dir_fd=directory), "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
        return os.fstat(handle.fileno())


def _sync_import_directory(directory_fd: int) -> None:
    """Sync through a readable handle to the already verified directory."""
    fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=directory_fd)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _remove_import_staging_directory(destination_fd: int, staging_fd: int, name: str) -> None:
    if not os.path.samestat(
        os.stat(name, dir_fd=destination_fd, follow_symlinks=False), os.fstat(staging_fd)
    ):
        raise ValueError("Import staging directory changed during cleanup.")
    for item in os.listdir(staging_fd):
        os.unlink(item, dir_fd=staging_fd)
    os.rmdir(name, dir_fd=destination_fd)


def import_workspace_bundle(
    bundle_path: Path,
    destination_root: Path,
    *,
    dry_run: bool = False,
    limits: Optional[PortabilityLimits] = None,
) -> WorkspaceImportResult:
    """Validate and publish a versioned workspace bundle file by file without overwriting."""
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

    import gzip
    import tarfile
    import zlib

    member_bytes: Dict[str, bytes] = {}
    seen_names: Set[str] = set()
    total_payload_uncompressed = 0
    tar_entry_count = 0
    extension_bytes = 0
    extension_depth = 0
    payload_file_count = 0
    manifest_budget = min(active_limits.max_manifest_bytes, active_limits.max_file_bytes)
    extension_budget = 1024 * 1024
    stream_budget = (
        active_limits.max_total_bytes + manifest_budget + extension_budget
        + active_limits.max_tar_entries * 2 * tarfile.BLOCKSIZE + tarfile.RECORDSIZE
    )
    extension_types = (
        tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
        tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK,
    )

    # This parsing hook is present in the supported CPython versions but absent from the stubs.
    process_tar_member = cast(
        Callable[[tarfile.TarInfo, tarfile.TarFile], tarfile.TarInfo],
        getattr(tarfile.TarInfo, "_proc_member"),
    )

    class BoundedTarInfo(tarfile.TarInfo):
        def _proc_member(self, archive: tarfile.TarFile) -> tarfile.TarInfo:
            # tarfile consumes extension records before returning the logical member.
            nonlocal tar_entry_count, extension_bytes, extension_depth
            tar_entry_count += 1
            if tar_entry_count > active_limits.max_tar_entries:
                raise ValueError(
                    f"Archive exceeds maximum tar entry metadata limit ({active_limits.max_tar_entries})."
                )
            if self.size < 0 or self.type == tarfile.GNUTYPE_SPARSE:
                raise ValueError("Unsupported tar size or sparse entry.")
            if self.type not in extension_types:
                return process_tar_member(self, archive)
            extension_bytes += self.size
            if self.size > 65536 or extension_bytes > extension_budget or extension_depth >= 8:
                raise ValueError("Archive exceeds tar extension metadata limit.")
            extension_depth += 1
            try:
                return process_tar_member(self, archive)
            finally:
                extension_depth -= 1

    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(bundle, flags), "rb") as source:
            opened = os.fstat(source.fileno())
            if not stat.S_ISREG(opened.st_mode) or opened.st_nlink > 1:
                raise ValueError("Refusing unsafe opened bundle file.")
            compressed = _BoundedArchiveReader(source.read, active_limits.max_archive_bytes, "archive")
            with gzip.GzipFile(fileobj=cast(BinaryIO, compressed), mode="rb") as archive:
                decoded = _BoundedArchiveReader(archive.read, stream_budget, "decoded TAR")
                with tarfile.open(fileobj=cast(BinaryIO, decoded), mode="r|", tarinfo=BoundedTarInfo) as tf:
                    while True:
                        member = tf.next()
                        if member is None:
                            break
                        members_cache = getattr(tf, "members", None)
                        if isinstance(members_cache, list):
                            members_cache.clear()
                        if member.pax_headers:
                            if len(member.pax_headers) > 64 or sum(
                                len(str(k)) + len(str(v)) for k, v in member.pax_headers.items()
                            ) > 65536:
                                raise ValueError(f"Archive member PAX header metadata exceeds limit: {member.name!r}")
                        if member.issym() or member.islnk() or member.isfifo() or member.ischr() or member.isblk():
                            raise ValueError(f"Unsupported or unsafe tar member type: {member.name!r}")
                        parts = _validate_archive_member_path(member.name, max_path_len=active_limits.max_path_len)
                        norm_name = "/".join(parts)
                        if norm_name in seen_names:
                            raise ValueError(f"Duplicate archive entry detected: {norm_name!r}")
                        seen_names.add(norm_name)

                        if member.sparse is not None:
                            raise ValueError(f"Unsupported sparse tar member: {member.name!r}")
                        if member.isdir():
                            if member.size:
                                raise ValueError(f"Tar directory has unexpected payload: {member.name!r}")
                            continue
                        if not member.isreg():
                            raise ValueError(f"Unsupported tar member kind: {member.name!r}")
                        is_manifest = norm_name == "manifest.json"
                        per_member_cap = manifest_budget if is_manifest else active_limits.max_file_bytes
                        if member.size < 0 or member.size > per_member_cap:
                            raise ValueError(
                                f"Archive member exceeds file size limit ({member.size} > {per_member_cap}): {norm_name}"
                            )
                        if not is_manifest:
                            payload_file_count += 1
                            if payload_file_count > active_limits.max_files:
                                raise ValueError(f"Archive exceeds maximum file count ({active_limits.max_files}).")
                            total_payload_uncompressed += member.size
                            if total_payload_uncompressed > active_limits.max_total_bytes:
                                raise ValueError(
                                    f"Archive exceeds total uncompressed limit ({total_payload_uncompressed} > {active_limits.max_total_bytes})."
                                )
                        extracted = tf.extractfile(member)
                        if extracted is None:
                            raise ValueError(f"Could not read archive member: {norm_name}")
                        payload = extracted.read(per_member_cap + 1)
                        if len(payload) != member.size:
                            raise ValueError(f"Archive member byte length mismatch: {norm_name}")
                        member_bytes[norm_name] = payload
                # tarfile stops at the TAR terminator. Consume through the gzip
                # trailer so truncation and CRC failures still reach the caller.
                while decoded.read(65536):
                    pass
    except (OSError, EOFError, tarfile.TarError, ValueError, zlib.error) as exc:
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
    except (ValueError, RecursionError) as exc:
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
    if not isinstance(raw_files, list) or len(raw_files) > active_limits.max_files:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=("Invalid manifest.json: 'files' must be a list within the file count limit.",),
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
        relative_parts = arcname.split("/")[1:]
        filename = relative_parts[-1]
        allowed = (
            not any(part.startswith(".") for part in relative_parts[:-1])
            and (
                (kind == "config" and relative_parts == [WORKSPACE_CONFIG_FILENAME])
                or (kind == "challenge_meta" and filename == CHALLENGE_META_FILENAME)
                or (kind == "documentation" and filename.lower() in _ALLOWED_DOC_FILENAMES)
            )
        )
        if not allowed:
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(f"Manifest entry is outside the workspace bundle allowlist: {arcname}",),
            )
        if kind in ("config", "challenge_meta"):
            try:
                metadata = json.loads(actual.decode("utf-8"))
                restored_legacy_url = False
                if kind == "config" and isinstance(metadata, dict):
                    ctf_url = metadata.get("ctf_url")
                    if isinstance(ctf_url, str):
                        portable_url = _without_legacy_url_placeholder(ctf_url)
                        restored_legacy_url = portable_url != ctf_url
                        metadata["ctf_url"] = portable_url
                if kind == "config":
                    sanitized = _sanitize_config_payload(metadata, keep_legacy_path=True)
                    installed_limit = MAX_WORKSPACE_CONFIG_BYTES
                else:
                    sanitized = _sanitize_challenge_meta_payload(metadata)
                    installed_limit = MAX_META_JSON_BYTES
                if metadata != json.loads(sanitized):
                    raise ValueError("Metadata includes fields or values outside the portable format.")
                if restored_legacy_url:
                    member_bytes[arcname] = sanitized
                if len(member_bytes[arcname]) > installed_limit:
                    raise ValueError(f"Metadata exceeds installed size limit of {installed_limit} bytes.")
            except (ValueError, RecursionError) as exc:
                return WorkspaceImportResult(
                    bundle_path=bundle,
                    destination_root=dest,
                    format_version=PORTABILITY_FORMAT_VERSION,
                    dry_run=dry_run,
                    errors=(f"Invalid portable metadata for {arcname}: {exc}",),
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
    try:
        try:
            dest = dest.resolve(strict=True)
        except FileNotFoundError:
            dest = dest.resolve()
    except (OSError, RuntimeError) as exc:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            errors=(f"Could not resolve import destination {dest}: {exc}",),
        )

    config_member = member_bytes.get(f"workspace/{WORKSPACE_CONFIG_FILENAME}")
    installs_config = config_member is not None
    installs_challenges = any(entry.kind == "challenge_meta" for entry in planned)
    config_url = json.loads(config_member).get("ctf_url") if config_member is not None else None
    event_url = _portable_ctf_url(config_url) if isinstance(config_url, str) else None
    has_event_url = event_url is not None

    # Preserve the archived ID for inspection and carry its provenance to operational consumers.
    installed_bytes = sum(len(member_bytes[entry.arcname]) for entry in planned)
    installed_size_error = (
        f"Installed metadata and files exceed the total size limit of {active_limits.max_total_bytes} bytes."
    )
    if installed_bytes > active_limits.max_total_bytes:
        return WorkspaceImportResult(
            bundle_path=bundle, destination_root=dest, format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run, files_planned=tuple(planned), errors=(installed_size_error,),
        )
    for entry in planned:
        if entry.kind != "challenge_meta":
            continue
        metadata = json.loads(member_bytes[entry.arcname])
        metadata[PORTABLE_EVENT_ORIGIN_KEY] = event_url if portable_event_matches(metadata, event_url) else None
        payload = (json.dumps(metadata, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > min(active_limits.max_file_bytes, MAX_META_JSON_BYTES):
            return WorkspaceImportResult(
                bundle_path=bundle, destination_root=dest, format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run, files_planned=tuple(planned),
                errors=(f"Stamped challenge metadata exceeds the installed size limit: {entry.arcname}",),
            )
        installed_bytes += len(payload) - len(member_bytes[entry.arcname])
        if installed_bytes > active_limits.max_total_bytes:
            return WorkspaceImportResult(
                bundle_path=bundle, destination_root=dest, format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run, files_planned=tuple(planned), errors=(installed_size_error,),
            )
        member_bytes[entry.arcname] = payload

    def verify_event_boundary() -> None:
        _verify_import_event_boundary(
            dest, installs_config=installs_config, installs_challenges=installs_challenges,
            has_event_url=has_event_url,
        )

    try:
        verify_event_boundary()
    except (OSError, ValueError) as exc:
        return WorkspaceImportResult(
            bundle_path=bundle, destination_root=dest, format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run, files_planned=tuple(planned), errors=(str(exc),),
        )

    staging_name = f".ctf_import_tmp_{_sha256_bytes(member_bytes['manifest.json'])[:24]}"
    staging_dir = dest / staging_name
    if os.path.lexists(staging_dir):
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            files_planned=tuple(planned),
            errors=(f"An import for this bundle is active or left staging data at {staging_dir}.",),
        )

    expected_directories: Dict[Path, os.stat_result] = {}
    for parent in (*reversed(dest.parents), dest):
        try:
            expected_directories[parent] = parent.lstat()
        except FileNotFoundError:
            break
        except OSError:
            break

    conflicts: List[str] = []
    seen_target_keys: Set[str] = set()
    target_pairs: List[Tuple[Path, str, bytes]] = []
    unbound_challenge_parents: Set[Path] = set()
    for entry in planned:
        rel_sub = entry.arcname[len("workspace/") :]
        check_env = entry.kind == "challenge_meta" and not has_event_url
        lexical_target = dest / rel_sub
        if check_env:
            unbound_challenge_parents.update(parent for parent in lexical_target.parents if dest in parent.parents)
        cur_check = dest
        for seg in Path(rel_sub).parts[:-1]:
            cur_check /= seg
            try:
                directory_stat = cur_check.lstat()
                if stat.S_ISLNK(directory_stat.st_mode):
                    raise ValueError(f"Refusing symlink directory inside destination: {cur_check}")
                if not stat.S_ISDIR(directory_stat.st_mode):
                    raise ValueError(f"Import parent is not a directory: {cur_check}")
                _require_no_nested_workspace(cur_check)
                if check_env and _has_marker(cur_check, ".env"):
                    raise ValueError(f"Import cannot verify the challenge event against the destination environment: {cur_check}")
                original = expected_directories.setdefault(cur_check, directory_stat)
                if not os.path.samestat(original, directory_stat):
                    raise ValueError(f"Import directory changed while planning: {cur_check}")
            except FileNotFoundError:
                break
            except (OSError, ValueError) as exc:
                return WorkspaceImportResult(
                    bundle_path=bundle,
                    destination_root=dest,
                    format_version=PORTABILITY_FORMAT_VERSION,
                    dry_run=dry_run,
                    errors=(str(exc),),
                )
        if os.path.lexists(lexical_target):
            conflicts.append(rel_sub)
            continue
        try:
            target = ensure_contained_path(dest, lexical_target)
            if target != lexical_target:
                raise ValueError(f"Import path changed while planning: {lexical_target}")
        except (OSError, RuntimeError, ValueError) as exc:
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(str(exc),),
            )
        target_key = os.path.normcase(str(target))
        if target_key in seen_target_keys:
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(f"Multiple archive entries resolve to the same destination path: {rel_sub}",),
            )
        seen_target_keys.add(target_key)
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

    for target, rel_sub, _ in target_pairs:
        if any(os.path.normcase(str(parent)) in seen_target_keys for parent in target.parents):
            return WorkspaceImportResult(
                bundle_path=bundle,
                destination_root=dest,
                format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run,
                errors=(f"An import parent is also a planned file: {rel_sub}",),
            )

    if dest.exists() and not dest.is_dir():
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=dry_run,
            files_planned=tuple(planned),
            errors=(f"Import destination is not a directory: {dest}",),
        )

    if installs_config:
        growth = {
            target for target, relative_path, _ in target_pairs if relative_path != WORKSPACE_CONFIG_FILENAME
        }
        for target, _, _ in target_pairs:
            for parent in target.parents:
                if parent == dest or parent in expected_directories:
                    break
                growth.add(parent)
        try:
            _check_event_config_destination(dest, allowed={}, reserved_entries=len(growth))
        except (OSError, ValueError) as exc:
            return WorkspaceImportResult(
                bundle_path=bundle, destination_root=dest, format_version=PORTABILITY_FORMAT_VERSION,
                dry_run=dry_run, files_planned=tuple(planned), errors=(str(exc),),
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

    if dest.exists() and not os.access(dest, os.W_OK | os.X_OK):
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=False,
            files_planned=tuple(planned),
            errors=(f"Destination directory is not writable: {dest}",),
        )

    if not _IMPORT_SUPPORTS_DIR_FD:
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=False,
            files_planned=tuple(planned),
            errors=("Live import requires descriptor-relative directory and hardlink support.",),
        )

    created_files: List[Tuple[Path, os.stat_result]] = []
    created_dirs: Dict[Path, Optional[os.stat_result]] = {}
    rollback_directories: Dict[Path, int] = {}
    rollback_handles = ExitStack()
    warnings: List[str] = []
    staging_allocated = False
    staging_fd: Optional[int] = None
    staging_identity: Optional[os.stat_result] = None

    def clean_staging() -> None:
        if staging_identity is None:
            return
        with _open_verified_directory(dest, expected_directories) as dest_fd:
            if staging_fd is not None:
                _remove_import_staging_directory(dest_fd, staging_fd, staging_name)
            elif os.path.samestat(
                staging_identity, os.stat(staging_name, dir_fd=dest_fd, follow_symlinks=False)
            ):
                os.rmdir(staging_name, dir_fd=dest_fd)
            else:
                raise ValueError("Import staging directory changed during cleanup.")
            try:
                _sync_import_directory(dest_fd)
            except OSError as exc:
                warnings.append(f"Staging removed. Could not sync import directory {dest}: {exc}")

    def verify_publication_boundary() -> None:
        verify_event_boundary()
        for parent in unbound_challenge_parents:
            with _open_verified_directory(parent, expected_directories, workspace_boundary=dest) as fd:
                if _has_marker(parent, ".env", dir_fd=fd):
                    raise ValueError(f"Destination gained an unverified event environment: {parent}")

    def verify_published_files() -> None:
        verify_publication_boundary()
        for path, original in created_files:
            with _open_verified_directory(path.parent, expected_directories, workspace_boundary=dest) as parent_fd:
                actual = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
                if not os.path.samestat(actual, original):
                    raise ValueError(f"Published file changed during import: {path}")

    try:
        with _open_verified_directory(dest, expected_directories, created_dirs) as dest_fd:
            os.mkdir(staging_name, 0o700, dir_fd=dest_fd)
            staging_allocated = True
            staging_identity = os.stat(staging_name, dir_fd=dest_fd, follow_symlinks=False)
            staging_fd = os.open(staging_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dest_fd)
            if not os.path.samestat(staging_identity, os.fstat(staging_fd)):
                os.close(staging_fd)
                staging_fd = None
                raise ValueError("Import staging directory changed after allocation.")
            staged = []
            for index, (target, rel_sub, payload) in enumerate(target_pairs):
                name = f"{index}.payload"
                mode = 0o600 if rel_sub == WORKSPACE_CONFIG_FILENAME else 0o644
                identity = _write_import_file(staging_fd, name, payload, mode=mode)
                staged.append((target, rel_sub, name, identity))

            recovery = {
                "format_version": PORTABILITY_FORMAT_VERSION,
                "bundle_manifest_sha256": _sha256_bytes(member_bytes["manifest.json"]),
                "files": [
                    {"path": rel_sub, "staged_name": name, "device": identity.st_dev, "inode": identity.st_ino,
                     "sha256": _sha256_bytes(member_bytes[entry.arcname])}
                    for (_, rel_sub, name, identity), entry in zip(staged, planned)
                ],
            }
            _write_import_file(staging_fd, "recovery.json", json.dumps(recovery).encode("utf-8"))
            os.fsync(staging_fd)
            _sync_import_directory(dest_fd)

        # Reserve the original parents and traversal headroom before publishing any files.
        try:
            for target, _, _, _ in staged:
                parent = target.parent
                if parent not in rollback_directories:
                    rollback_directories[parent] = rollback_handles.enter_context(
                        _open_verified_directory(parent, expected_directories, created_dirs, workspace_boundary=dest)
                    )
            if staged:
                with ExitStack() as reserve:
                    for _ in range(2):
                        reserve.callback(os.close, os.dup(staging_fd))
        except OSError as exc:
            if exc.errno in (errno.EMFILE, errno.ENFILE):
                raise OSError("Insufficient file descriptors to publish workspace safely.") from exc
            raise

        verify_publication_boundary()
        # A newly restored config only becomes discoverable after the other files are in place.
        for target, rel_sub, name, identity in sorted(staged, key=lambda item: item[1] == WORKSPACE_CONFIG_FILENAME):
            if rel_sub == WORKSPACE_CONFIG_FILENAME:
                verify_published_files()
                _check_event_config_destination(
                    dest, allowed=dict(created_files), staging=(staging_dir, staging_identity)
                )
            with _open_verified_directory(target.parent, expected_directories, workspace_boundary=dest):
                parent_fd = rollback_directories[target.parent]
                created_files.append((target, identity))
                _publish_file_no_replace(
                    Path(name), target, src_dir_fd=staging_fd, dst_dir_fd=parent_fd
                )
                os.unlink(name, dir_fd=staging_fd)
                _sync_import_directory(parent_fd)
        verify_published_files()
        try:
            clean_staging()
        except (OSError, ValueError) as exc:
            warnings.append(f"Import published. Could not confirm staging cleanup at {staging_dir}: {exc}")
        else:
            staging_allocated = False
        verify_published_files()

    except BaseException as exc:
        leftover_files: List[Path] = []
        leftover_dirs: List[Path] = []
        for path, original in reversed(created_files):
            parent_fd = rollback_directories[path.parent]
            try:
                actual = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
                if os.path.samestat(actual, original):
                    os.unlink(path.name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            except OSError:
                leftover_files.append(path)
        rollback_handles.close()
        if staging_allocated:
            try:
                if leftover_files or staging_identity is None:
                    leftover_dirs.append(staging_dir)
                else:
                    clean_staging()
            except (OSError, ValueError):
                leftover_dirs.append(staging_dir)
        for path, original in reversed(list(created_dirs.items())):
            if original is None:
                leftover_dirs.append(path)
                continue
            try:
                with _open_verified_directory(path.parent, expected_directories) as parent_fd:
                    if os.path.samestat(os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False), original):
                        os.rmdir(path.name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            except (OSError, ValueError):
                leftover_dirs.append(path)
        if not isinstance(exc, Exception):
            raise
        if leftover_files or leftover_dirs:
            remaining = ", ".join(str(path) for path in (leftover_files + leftover_dirs)[:5])
            error = (
                f"Import failed; rollback incomplete ({len(leftover_files)} file(s) remain, "
                f"{len(leftover_dirs)} directories may remain) at {remaining}: {exc}"
            )
        else:
            error = f"Import failed and rolled back cleanly: {exc}"
        return WorkspaceImportResult(
            bundle_path=bundle,
            destination_root=dest,
            format_version=PORTABILITY_FORMAT_VERSION,
            dry_run=False,
            files_planned=tuple(planned),
            files_written=len(leftover_files),
            warnings=tuple(warnings),
            errors=(error,),
        )

    finally:
        rollback_handles.close()
        if staging_fd is not None:
            os.close(staging_fd)
    return WorkspaceImportResult(
        bundle_path=bundle,
        destination_root=dest,
        format_version=PORTABILITY_FORMAT_VERSION,
        dry_run=False,
        files_planned=tuple(planned),
        files_written=len(created_files),
        warnings=tuple(warnings),
    )
