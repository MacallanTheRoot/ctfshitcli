"""
File Downloader Module
Handles downloading challenge attachments from CTFd via async streaming.

Design:
  - download_challenge_files() fetches challenge details, extracts file URLs,
    and downloads each to the destination directory.
  - Uses aiohttp streaming for memory-efficient large file handling.
  - Enforces trusted-origin authentication boundaries and manual redirect checks.
  - Validates attachment filenames and destination paths, streams via private
    temporary files, and atomically replaces targets.
  - Delegates archive extraction to src.archive_security.extract_archive_safely().
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import logging
import math
import os
import re
import secrets
import stat
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

import aiohttp
from rich.console import Console
from rich.markup import escape
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TransferSpeedColumn,
)

from ctfshitcli.api_client import APIError, CTFdAPIClient
from ctfshitcli.exceptions import (
    DownloadResourceLimitError as DownloadResourceLimitError,
    DownloadSecurityError as DownloadSecurityError,
)
from ctfshitcli.archive_security import (
    ArchiveLimits,
    is_supported_archive,
    extract_archive_safely,
)
from ctfshitcli.security import (
    HttpOrigin,
    ensure_contained_path,
    is_loopback_host,
    is_sensitive_local_host,
    parse_http_origin,
    redact_text,
    sanitize_url,
    strip_control_chars,
    supports_dir_fd,
    write_regular_file_at_fd,
    write_text_file_atomic,
    write_text_file_exclusive,
)

logger = logging.getLogger(__name__)
console = Console()

# Default chunk size for streaming (64 KB)
CHUNK_SIZE = 65536
DEFAULT_MAX_REDIRECTS = 5
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

PROTECTED_ATTACHMENT_NAMES: frozenset[str] = frozenset(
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


# DownloadSecurityError and DownloadResourceLimitError are re-exported from ctfshitcli.exceptions


@dataclass(frozen=True)
class DownloadLimits:
    """Finite resource boundaries enforced for single and bulk attachment downloads."""

    max_file_bytes: int = 256 * 1024 * 1024  # 256 MiB
    max_total_bytes: int = 1024 * 1024 * 1024  # 1 GiB
    max_files: int = 200
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    request_timeout_seconds: float = 300.0

    def __post_init__(self) -> None:
        for name in ("max_file_bytes", "max_total_bytes", "max_files", "max_redirects"):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")
        if isinstance(self.request_timeout_seconds, bool) or not isinstance(
            self.request_timeout_seconds, (int, float)
        ):
            raise ValueError(
                f"request_timeout_seconds must be a positive number, got {self.request_timeout_seconds!r}"
            )
        tval = float(self.request_timeout_seconds)
        if not math.isfinite(tval) or tval <= 0.0:
            raise ValueError(
                f"request_timeout_seconds must be finite and positive, got {self.request_timeout_seconds!r}"
            )
        if self.max_file_bytes > self.max_total_bytes:
            raise ValueError("max_file_bytes cannot exceed max_total_bytes")


@dataclass
class DownloadBudget:
    """Mutable shared resource budget across one or more attachment downloads."""

    limits: DownloadLimits
    bytes_transferred: int = 0
    files_downloaded: int = 0
    files_skipped: int = 0
    files_rejected_budget: int = 0
    failed_files: List[str] = field(default_factory=list)
    exhausted: bool = False
    exhaustion_reason: Optional[str] = None

    def check_can_start_file(self) -> None:
        if self.exhausted:
            raise DownloadResourceLimitError(
                self.exhaustion_reason or "Download budget exhausted."
            )
        if self.files_downloaded >= self.limits.max_files:
            self.exhausted = True
            self.exhaustion_reason = (
                f"Download file-count budget reached ({self.limits.max_files} files)."
            )
            self.files_rejected_budget += 1
            raise DownloadResourceLimitError(self.exhaustion_reason)
        if self.bytes_transferred >= self.limits.max_total_bytes:
            self.exhausted = True
            self.exhaustion_reason = (
                f"Download aggregate byte budget reached ({self.limits.max_total_bytes} bytes)."
            )
            self.files_rejected_budget += 1
            raise DownloadResourceLimitError(self.exhaustion_reason)

    def check_declared_size(self, declared_bytes: int) -> None:
        if declared_bytes > self.limits.max_file_bytes:
            self.files_rejected_budget += 1
            raise DownloadResourceLimitError(
                f"Attachment declared size exceeds per-file limit ({declared_bytes} > {self.limits.max_file_bytes} bytes)."
            )
        if self.bytes_transferred + declared_bytes > self.limits.max_total_bytes:
            self.exhausted = True
            self.exhaustion_reason = (
                f"Attachment declared size exceeds remaining aggregate budget "
                f"({self.bytes_transferred + declared_bytes} > {self.limits.max_total_bytes} bytes)."
            )
            self.files_rejected_budget += 1
            raise DownloadResourceLimitError(self.exhaustion_reason)

    def consume_bytes(self, chunk_len: int) -> None:
        self.bytes_transferred += chunk_len
        if self.bytes_transferred > self.limits.max_total_bytes:
            self.exhausted = True
            self.exhaustion_reason = (
                f"Download exceeded aggregate byte budget ({self.bytes_transferred} > {self.limits.max_total_bytes} bytes)."
            )
            self.files_rejected_budget += 1
            raise DownloadResourceLimitError(self.exhaustion_reason)

    def record_file_completed(self) -> None:
        self.files_downloaded += 1

    def record_file_skipped(self) -> None:
        self.files_skipped += 1


def _safe_terminal_text(value: object) -> str:
    return escape(strip_control_chars(redact_text(str(value))))


def _extract_archive(
    archive_path: Path,
    dest_dir: Path,
    delete_after: bool = False,
    password: Optional[str] = None,
    *,
    limits: Optional[ArchiveLimits] = None,
) -> List[Path]:
    """Extract a supported archive safely into `dest_dir`."""
    return extract_archive_safely(
        archive_path,
        dest_dir,
        delete_after=delete_after,
        password=password,
        limits=limits,
    )


def _assert_allowed_target_host(origin: HttpOrigin, trusted_origin: HttpOrigin) -> None:
    allow_loopback = is_loopback_host(trusted_origin.host)
    if is_sensitive_local_host(origin.host, allow_loopback=allow_loopback):
        raise DownloadSecurityError(
            f"Refusing attachment request to restricted host: {origin.host}"
        )


def _resolve_file_url(base_url: str, file_url: str) -> str:
    """
    Resolve and validate a CTFd attachment URL against `base_url`.

    Rejects unsafe schemes, control characters, backslashes, embedded userinfo,
    and restricted local/metadata destinations.
    """
    if not isinstance(file_url, str) or not file_url.strip():
        raise DownloadSecurityError("Attachment URL must not be empty.")

    raw = file_url.strip()
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or ch.isspace() for ch in raw):
        raise DownloadSecurityError("Attachment URL contains unsafe whitespace or control characters.")

    try:
        base_origin = parse_http_origin(base_url, allow_userinfo=True)
    except ValueError as exc:
        raise DownloadSecurityError(f"Invalid CTFd base URL: {exc}") from exc

    if raw.startswith("//"):
        if "\\" in raw.split("/", 3)[2]:
            raise DownloadSecurityError("Network-path attachment URL contains backslashes.")
        resolved = f"{base_origin.scheme}:{raw}"
    elif "://" in raw or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", raw):
        resolved = raw
    else:
        if raw.startswith("/\\") or "\\" in raw.split("?", 1)[0]:
            raise DownloadSecurityError("Relative attachment URL contains backslashes.")
        base_parts = urlsplit(base_url.strip())
        clean_base_netloc = (
            f"[{base_origin.host}]" if ":" in base_origin.host else base_origin.host
        )
        if base_parts.port is not None:
            clean_base_netloc = f"{clean_base_netloc}:{base_parts.port}"
        base_prefix = base_parts.path.rstrip("/")
        rel = raw if raw.startswith("/") else f"/{raw}"
        rel_parts = urlsplit(rel)
        resolved = urlunsplit(
            (base_origin.scheme, clean_base_netloc, f"{base_prefix}{rel_parts.path}", rel_parts.query, "")
        )

    try:
        target_origin = parse_http_origin(resolved, allow_userinfo=False)
    except ValueError as exc:
        raise DownloadSecurityError(
            f"Unsafe or unsupported attachment URL ({sanitize_url(raw)}): {exc}"
        ) from exc

    _assert_allowed_target_host(target_origin, base_origin)
    return resolved


def _validate_filename_token(name: str) -> str:
    if not name or name in (".", ".."):
        raise ValueError(f"Unsafe attachment filename: {name!r}")
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in name):
        raise ValueError("Attachment filename contains control characters.")
    if "/" in name or "\\" in name or _WINDOWS_DRIVE_RE.match(name):
        raise ValueError(f"Attachment filename contains path separators or drive prefix: {name!r}")
    return name


def _extract_filename(file_url: str, fallback: str = "download") -> str:
    """Extract and validate a safe filename from a URL, stripping query strings."""
    parsed = urlsplit(file_url)
    path = parsed.path or ""
    if not path or path.endswith("/"):
        return _validate_filename_token(fallback)

    raw_segment = path.rsplit("/", 1)[-1]
    if not raw_segment:
        return _validate_filename_token(fallback)

    decoded_segment = unquote(raw_segment)
    _validate_filename_token(raw_segment)
    _validate_filename_token(decoded_segment)

    if "." not in decoded_segment:
        return _validate_filename_token(fallback)
    return decoded_segment


def _assert_safe_regular_destination(dest_path: Path) -> None:
    try:
        st = os.lstat(dest_path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise DownloadSecurityError(f"Refusing to overwrite symlink destination: {dest_path.name}")
    if not stat.S_ISREG(st.st_mode):
        raise DownloadSecurityError(f"Refusing to overwrite non-regular destination: {dest_path.name}")


def validate_attachment_destination(
    dest_dir: Path,
    filename: str,
    *,
    seen_names: Optional[Set[str]] = None,
) -> Path:
    """Validate attachment filename, collision policy, containment, and target filesystem object."""
    _validate_filename_token(filename)
    lowered = filename.lower()
    if lowered in PROTECTED_ATTACHMENT_NAMES:
        raise ValueError(f"Refusing protected workspace filename: {filename!r}")

    if seen_names is not None:
        if lowered in seen_names:
            raise ValueError(f"Duplicate attachment filename in challenge: {filename!r}")
        seen_names.add(lowered)

    dest_path = dest_dir / filename
    try:
        st = os.lstat(dest_path)
    except FileNotFoundError:
        return ensure_contained_path(dest_dir, dest_path)

    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink attachment destination: {filename!r}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular attachment destination: {filename!r}")

    return ensure_contained_path(dest_dir, dest_path)


_MAX_CONTENT_LENGTH_DIGITS = 18


def _parse_content_length(raw_value: Optional[str]) -> Optional[int]:
    if not raw_value:
        return None
    cleaned = raw_value.strip()
    if not (cleaned.isascii() and cleaned.isdigit()):
        return None
    if len(cleaned) > _MAX_CONTENT_LENGTH_DIGITS:
        return None
    val = int(cleaned)
    return val if val > 0 else None


def _declared_content_length_exceeds(raw_value: Optional[str], limit: int) -> bool:
    if not raw_value:
        return False
    cleaned = raw_value.strip()
    if not (cleaned.isascii() and cleaned.isdigit()):
        return False
    if len(cleaned) > _MAX_CONTENT_LENGTH_DIGITS:
        return True
    return int(cleaned) > limit


def _build_external_session(reference_session: aiohttp.ClientSession) -> aiohttp.ClientSession:
    connector = aiohttp.TCPConnector(limit=20, ttl_dns_cache=300)
    try:
        return aiohttp.ClientSession(
            cookie_jar=aiohttp.DummyCookieJar(),
            timeout=reference_session.timeout,
            connector=connector,
            trust_env=False,
        )
    except BaseException:
        try:
            asyncio.get_running_loop().create_task(connector.close())
        except RuntimeError:
            pass
        raise


def _get_process_umask() -> int:
    """Return the process creation mask without mutating it on Linux."""
    if os.name == "posix":
        status_path = Path("/proc/self/status")
        try:
            for line in status_path.read_text(encoding="utf-8").splitlines():
                if line.startswith("Umask:"):
                    return int(line.split(":", 1)[1].strip(), 8)
        except (OSError, ValueError):
            pass
    current = os.umask(0o077)
    os.umask(current)
    return current


def _resolve_existing_regular_mode(dest_path: Path, parent_fd: Optional[int]) -> Optional[int]:
    try:
        if parent_fd is not None:
            st = os.stat(dest_path.name, dir_fd=parent_fd, follow_symlinks=False)
        else:
            st = os.lstat(dest_path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise DownloadSecurityError(f"Refusing unsafe destination target: {dest_path.name}")
    return stat.S_IMODE(st.st_mode) & 0o777


async def download_file(
    session: aiohttp.ClientSession,
    url: str,
    dest_path: Path,
    headers: Optional[Dict[str, str]] = None,
    progress: Optional[Progress] = None,
    task_id: Optional[Any] = None,
    chunk_size: int = CHUNK_SIZE,
    *,
    trusted_origin: Optional[HttpOrigin] = None,
    external_session: Optional[aiohttp.ClientSession] = None,
    max_redirects: Optional[int] = None,
    dest_root: Optional[Path] = None,
    limits: Optional[DownloadLimits] = None,
    budget: Optional[DownloadBudget] = None,
    _external_session_factory: Optional[Callable[[], Awaitable[aiohttp.ClientSession]]] = None,
) -> Path:
    """
    Stream-download a single file from `url` to `dest_path` with trusted-origin
    authentication isolation, bounded manual redirects, resource limits, and atomic file commit.
    """
    effective_limits = limits or (budget.limits if budget is not None else DownloadLimits())
    effective_redirects = (
        effective_limits.max_redirects if max_redirects is None else max_redirects
    )

    try:
        current_origin = parse_http_origin(url, allow_userinfo=False)
    except ValueError as exc:
        raise DownloadSecurityError(f"Unsafe download URL ({sanitize_url(url)}): {exc}") from exc

    effective_trusted = trusted_origin or current_origin
    _assert_allowed_target_host(current_origin, effective_trusted)

    if dest_root is not None:
        ensure_contained_path(dest_root, dest_path)

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.islink(dest_path.parent):
        raise DownloadSecurityError(f"Refusing symlink destination parent: {dest_path.parent}")
    _assert_safe_regular_destination(dest_path)

    if budget is not None:
        budget.check_can_start_file()

    safe_auth_headers = {
        k: v for k, v in (headers or {}).items() if k.lower() not in ("referer", "content-type")
    }

    owns_external_session = False
    ext_sess = external_session
    current_url = url
    visited_urls: Set[str] = {current_url}
    left_trusted_origin = current_origin != effective_trusted
    deadline = time.monotonic() + effective_limits.request_timeout_seconds

    tmp_name = f".{dest_path.name}.{secrets.token_hex(8)}.part"
    tmp_path = dest_path.parent / tmp_name
    parent_fd: Optional[int] = None
    file_fd: Optional[int] = None
    tmp_created = False

    def _effective_request_timeout() -> aiohttp.ClientTimeout:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError("Download request deadline exceeded.")
        session_total = getattr(getattr(session, "timeout", None), "total", None)
        if isinstance(session_total, (int, float)) and session_total > 0:
            cap = min(remaining, float(session_total))
        else:
            cap = remaining
        return aiohttp.ClientTimeout(total=cap, connect=min(10.0, cap))

    try:
        for hop in range(effective_redirects + 1):
            if left_trusted_origin:
                if ext_sess is None:
                    if _external_session_factory is not None:
                        ext_sess = await _external_session_factory()
                    else:
                        ext_sess = _build_external_session(session)
                        owns_external_session = True
                active_session = ext_sess
                req_headers: Dict[str, str] = {}
            else:
                active_session = session
                req_headers = safe_auth_headers

            if getattr(active_session, "closed", False):
                raise APIError("HTTP session is closed.")

            async with active_session.get(
                current_url,
                headers=req_headers,
                allow_redirects=False,
                timeout=_effective_request_timeout(),
            ) as resp:
                if resp.status in _REDIRECT_STATUSES:
                    if hop >= effective_redirects:
                        raise DownloadSecurityError(
                            f"Exceeded maximum redirect limit ({effective_redirects}) for {sanitize_url(url)}"
                        )
                    location = resp.headers.get("Location")
                    if not location or not location.strip():
                        raise DownloadSecurityError(
                            f"Redirect response missing Location header for {sanitize_url(current_url)}"
                        )
                    next_raw = urljoin(current_url, location.strip())
                    try:
                        next_origin = parse_http_origin(next_raw, allow_userinfo=False)
                    except ValueError as exc:
                        raise DownloadSecurityError(
                            f"Unsafe redirect target ({sanitize_url(next_raw)}): {exc}"
                        ) from exc

                    if current_origin.scheme == "https" and next_origin.scheme != "https":
                        raise DownloadSecurityError(
                            f"Refusing HTTPS to HTTP downgrade redirect to {sanitize_url(next_raw)}"
                        )

                    _assert_allowed_target_host(next_origin, effective_trusted)

                    if next_raw in visited_urls:
                        raise DownloadSecurityError(
                            f"Redirect loop detected while downloading {sanitize_url(url)}"
                        )
                    visited_urls.add(next_raw)

                    if next_origin != effective_trusted:
                        left_trusted_origin = True

                    current_url = next_raw
                    current_origin = next_origin
                    continue

                if resp.status >= 400 or resp.status < 200:
                    resp.close()
                    raise APIError(
                        f"Download failed for {sanitize_url(current_url)}: HTTP {resp.status}"
                    )

                raw_cl = resp.headers.get("Content-Length")
                if _declared_content_length_exceeds(raw_cl, effective_limits.max_file_bytes):
                    resp.close()
                    raise DownloadResourceLimitError(
                        f"Declared Content-Length exceeds per-file limit ({effective_limits.max_file_bytes} bytes)."
                    )
                total = _parse_content_length(raw_cl)
                if total is not None and budget is not None:
                    try:
                        budget.check_declared_size(total)
                    except DownloadResourceLimitError:
                        resp.close()
                        raise

                if progress and task_id is not None and total:
                    progress.update(task_id, total=total)

                o_nofollow = getattr(os, "O_NOFOLLOW", 0)
                if supports_dir_fd():
                    o_dir = getattr(os, "O_DIRECTORY")
                    parent_fd = os.open(dest_path.parent, os.O_RDONLY | o_dir | o_nofollow)
                    file_fd = os.open(
                        tmp_name,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow,
                        0o600,
                        dir_fd=parent_fd,
                    )
                else:
                    file_fd = os.open(
                        tmp_path,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow,
                        0o600,
                    )
                tmp_created = True
                if hasattr(os, "fchmod"):
                    os.fchmod(file_fd, 0o600)

                existing_mode = _resolve_existing_regular_mode(dest_path, parent_fd)
                final_mode = (
                    existing_mode
                    if existing_mode is not None
                    else (0o644 & ~_get_process_umask())
                )

                file_bytes_written = 0
                with os.fdopen(file_fd, "wb") as handle:
                    file_fd = None
                    async for chunk in resp.content.iter_chunked(chunk_size):
                        if time.monotonic() > deadline:
                            resp.close()
                            raise asyncio.TimeoutError("Download request deadline exceeded.")
                        chunk_len = len(chunk)
                        file_bytes_written += chunk_len
                        if file_bytes_written > effective_limits.max_file_bytes:
                            resp.close()
                            raise DownloadResourceLimitError(
                                f"Streamed download exceeded per-file limit "
                                f"({file_bytes_written} > {effective_limits.max_file_bytes} bytes)."
                            )
                        if budget is not None:
                            try:
                                budget.consume_bytes(chunk_len)
                            except DownloadResourceLimitError:
                                resp.close()
                                raise
                        handle.write(chunk)
                        if progress and task_id is not None:
                            progress.update(task_id, advance=chunk_len)
                    handle.flush()
                    os.fsync(handle.fileno())
                    if hasattr(os, "fchmod"):
                        os.fchmod(handle.fileno(), final_mode)

                if parent_fd is not None:
                    _resolve_existing_regular_mode(dest_path, parent_fd)
                    if not hasattr(os, "fchmod") and hasattr(os, "chmod"):
                        os.chmod(tmp_path, final_mode)
                    os.replace(tmp_name, dest_path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                else:
                    _assert_safe_regular_destination(dest_path)
                    if not hasattr(os, "fchmod") and hasattr(os, "chmod"):
                        os.chmod(tmp_path, final_mode)
                    os.replace(tmp_path, dest_path)

                tmp_created = False
                if budget is not None:
                    budget.record_file_completed()
                logger.info("Downloaded: %s (%d bytes)", dest_path.name, file_bytes_written)
                return dest_path

        raise DownloadSecurityError(f"Redirect resolution failed for {sanitize_url(url)}")

    except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
        raise APIError(
            redact_text(f"Network error downloading {sanitize_url(current_url)}: {exc}")
        ) from exc
    finally:
        if file_fd is not None:
            try:
                os.close(file_fd)
            except OSError:
                pass
        if tmp_created:
            try:
                if parent_fd is not None:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                elif os.path.lexists(tmp_path):
                    os.unlink(tmp_path)
            except OSError:
                pass
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass
        if owns_external_session and ext_sess is not None:
            sess_to_close = ext_sess
            ext_sess = None
            if not sess_to_close.closed:
                await sess_to_close.close()


def _safe_update_challenge_description(
    dest_dir: Path,
    challenge_id: int,
    description: str,
) -> None:
    """Safely update README.md placeholder or exclusively create challenge_description.md."""
    readme_path = dest_dir / "README.md"
    placeholder = "<!-- Paste the challenge description here -->"

    if supports_dir_fd():
        o_dir = getattr(os, "O_DIRECTORY")
        o_nofollow = getattr(os, "O_NOFOLLOW")
        dir_fd = os.open(dest_dir, os.O_RDONLY | o_dir | o_nofollow)
        try:
            try:
                st = os.stat("README.md", dir_fd=dir_fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    raise ValueError("Refusing symlink or non-regular README.md")
                fd = os.open("README.md", os.O_RDONLY | o_nofollow, dir_fd=dir_fd)
                with os.fdopen(fd, "r", encoding="utf-8") as handle:
                    content = handle.read()
                if placeholder in content:
                    updated = content.replace(placeholder, description)
                    write_regular_file_at_fd(dir_fd, "README.md", updated, exclusive=False)
                    logger.info("Updated README.md with description for challenge #%d", challenge_id)
                return
            except FileNotFoundError:
                pass

            try:
                st_desc = os.stat("challenge_description.md", dir_fd=dir_fd, follow_symlinks=False)
                if stat.S_ISLNK(st_desc.st_mode) or not stat.S_ISREG(st_desc.st_mode):
                    raise ValueError("Refusing symlink or non-regular challenge_description.md")
                return
            except FileNotFoundError:
                pass

            if write_regular_file_at_fd(dir_fd, "challenge_description.md", description, exclusive=True):
                logger.info("Created challenge_description.md for challenge #%d", challenge_id)
        finally:
            os.close(dir_fd)
        return

    if os.path.lexists(readme_path):
        st = os.lstat(readme_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError("Refusing symlink or non-regular README.md")
        content = readme_path.read_text(encoding="utf-8")
        if placeholder in content:
            write_text_file_atomic(
                readme_path,
                content.replace(placeholder, description),
                preserve_existing_mode=True,
            )
            logger.info("Updated README.md with description for challenge #%d", challenge_id)
    else:
        desc_path = dest_dir / "challenge_description.md"
        if write_text_file_exclusive(desc_path, description):
            logger.info("Created challenge_description.md for challenge #%d", challenge_id)


async def download_challenge_files(
    api_client: CTFdAPIClient,
    challenge_id: int,
    dest_dir: Path,
    overwrite: bool = False,
    show_progress: bool = True,
    extract: bool = False,
    delete_archive: bool = False,
    *,
    limits: Optional[DownloadLimits] = None,
    budget: Optional[DownloadBudget] = None,
    archive_limits: Optional[ArchiveLimits] = None,
) -> List[Path]:
    """
    Fetch challenge details from CTFd and download all attached files.

    Raises:
        APIError:   If challenge fetch fails, session is closed, or destination is unsafe.
        ValueError: If challenge has no attached files.
    """
    raw_dest = Path(dest_dir)
    if os.path.lexists(raw_dest):
        st = os.lstat(raw_dest)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise DownloadSecurityError(f"Refusing symlink or non-directory destination: {raw_dest}")
    raw_dest.mkdir(parents=True, exist_ok=True)
    dest_root = raw_dest.resolve()

    logger.info("Fetching challenge #%d details for file download", challenge_id)
    challenge = await api_client.get_challenge(challenge_id)

    files: List[str] = challenge.get("files", [])
    if not files:
        raise ValueError(
            f"Challenge #{challenge_id} ({challenge.get('name', '?')}) "
            "has no attached files."
        )

    if show_progress:
        console.print(
            f"\n[bold cyan]📥 Downloading {len(files)} file(s) "
            f"for challenge #{challenge_id}: "
            f"[green]{_safe_terminal_text(challenge.get('name'))}[/green][/bold cyan]"
        )

    session = api_client.session
    if session is None or getattr(session, "closed", False):
        raise APIError(
            "API client session is not open. "
            "Call download_challenge_files within 'async with api_client'."
        )

    base_url = api_client.base_url
    try:
        trusted_origin = parse_http_origin(base_url, allow_userinfo=True)
    except ValueError as exc:
        raise DownloadSecurityError(f"Invalid CTFd base URL: {exc}") from exc

    auth_headers = api_client._get_headers()
    download_headers = {
        k: v for k, v in auth_headers.items() if k.lower() not in ("content-type", "referer")
    }

    downloaded: List[Path] = []
    failed: List[str] = []
    seen_names: Set[str] = set()
    external_session: Optional[aiohttp.ClientSession] = None
    active_budget = budget or DownloadBudget(limits or DownloadLimits())
    active_limits = limits or active_budget.limits

    async def _get_external_session() -> aiohttp.ClientSession:
        nonlocal external_session
        if external_session is None or external_session.closed:
            external_session = _build_external_session(session)
        return external_session

    try:
        if show_progress:
            with Progress(
                SpinnerColumn(style="cyan"),
                TextColumn("[bold blue]{task.fields[filename]}", justify="right"),
                BarColumn(bar_width=30, style="cyan", complete_style="green"),
                DownloadColumn(),
                TransferSpeedColumn(),
                TimeElapsedColumn(),
                console=console,
                transient=False,
            ) as progress:
                for raw_url in files:
                    try:
                        abs_url = _resolve_file_url(base_url, raw_url)
                        filename = _extract_filename(abs_url, fallback=f"challenge_{challenge_id}_file")
                        dest_path = validate_attachment_destination(
                            dest_root, filename, seen_names=seen_names
                        )
                    except (APIError, ValueError) as exc:
                        safe_err = _safe_terminal_text(exc)
                        logger.error("Rejected attachment for challenge #%d: %s", challenge_id, redact_text(str(exc)))
                        bad_name = redact_text(sanitize_url(str(raw_url)))
                        failed.append(bad_name)
                        active_budget.failed_files.append(bad_name)
                        console.print(f"  [red]✗ Rejected:[/red] {safe_err}")
                        continue

                    safe_name = _safe_terminal_text(filename)
                    if dest_path.exists() and not overwrite:
                        console.print(
                            f"  [yellow]⊘ Skipped[/yellow] {safe_name} "
                            "[dim](already exists)[/dim]"
                        )
                        downloaded.append(dest_path)
                        active_budget.record_file_skipped()
                        continue

                    if active_budget.exhausted:
                        failed.append(filename)
                        active_budget.failed_files.append(filename)
                        console.print(
                            f"  [red]✗ Stopped:[/red] {safe_name} — {_safe_terminal_text(active_budget.exhaustion_reason)}"
                        )
                        break

                    task_id = progress.add_task("download", filename=safe_name, total=None)
                    try:
                        path = await download_file(
                            session=session,
                            url=abs_url,
                            dest_path=dest_path,
                            headers=download_headers,
                            progress=progress,
                            task_id=task_id,
                            trusted_origin=trusted_origin,
                            dest_root=dest_root,
                            limits=active_limits,
                            budget=active_budget,
                            _external_session_factory=_get_external_session,
                        )
                        downloaded.append(path)
                        progress.update(task_id, description=f"[green]✓[/green] {safe_name}")
                    except DownloadResourceLimitError as exc:
                        logger.error("Resource limit reached for %s: %s", filename, redact_text(str(exc)))
                        failed.append(filename)
                        active_budget.failed_files.append(filename)
                        progress.update(task_id, description=f"[red]✗[/red] {safe_name}")
                        console.print(f"  [red]✗ Limit:[/red] {safe_name} — {_safe_terminal_text(exc)}")
                        if active_budget.exhausted:
                            break
                    except APIError as exc:
                        logger.error("Failed to download %s: %s", filename, redact_text(str(exc)))
                        failed.append(filename)
                        active_budget.failed_files.append(filename)
                        progress.update(task_id, description=f"[red]✗[/red] {safe_name}")
                        console.print(f"  [red]✗ Failed:[/red] {safe_name} — {_safe_terminal_text(exc)}")

            if downloaded:
                console.print(
                    f"\n[green]✓ Downloaded {len(downloaded)} file(s) → {_safe_terminal_text(dest_root)}[/green]"
                )
            if failed:
                console.print(
                    f"[red]✗ {len(failed)} file(s) failed: {', '.join(_safe_terminal_text(f) for f in failed)}[/red]"
                )
        else:
            for raw_url in files:
                try:
                    abs_url = _resolve_file_url(base_url, raw_url)
                    filename = _extract_filename(abs_url, fallback=f"challenge_{challenge_id}_file")
                    dest_path = validate_attachment_destination(
                        dest_root, filename, seen_names=seen_names
                    )
                except (APIError, ValueError) as exc:
                    logger.error("[pull-all] Rejected attachment: %s", redact_text(str(exc)))
                    bad_name = sanitize_url(str(raw_url))
                    failed.append(bad_name)
                    active_budget.failed_files.append(bad_name)
                    continue

                if dest_path.exists() and not overwrite:
                    downloaded.append(dest_path)
                    active_budget.record_file_skipped()
                    continue

                if active_budget.exhausted:
                    failed.append(filename)
                    active_budget.failed_files.append(filename)
                    break

                try:
                    path = await download_file(
                        session=session,
                        url=abs_url,
                        dest_path=dest_path,
                        headers=download_headers,
                        trusted_origin=trusted_origin,
                        dest_root=dest_root,
                        limits=active_limits,
                        budget=active_budget,
                        _external_session_factory=_get_external_session,
                    )
                    downloaded.append(path)
                    logger.info("[pull-all] Downloaded: %s", filename)
                except DownloadResourceLimitError as exc:
                    logger.error("[pull-all] Resource limit reached for %s: %s", filename, redact_text(str(exc)))
                    failed.append(filename)
                    active_budget.failed_files.append(filename)
                    if active_budget.exhausted:
                        break
                except APIError as exc:
                    logger.error("[pull-all] Failed to download %s: %s", filename, redact_text(str(exc)))
                    failed.append(filename)
                    active_budget.failed_files.append(filename)
    finally:
        if external_session is not None:
            sess_to_close = external_session
            external_session = None
            if not sess_to_close.closed:
                await sess_to_close.close()

    # ── Extraction ────────────────────────────────────────────────────────────
    if extract and downloaded:
        archive_password: Optional[str] = None
        description = challenge.get("description")
        if description:
            pwd_match = re.search(
                r"(?:parola|şifre|password|zip şifresi)\s*[:=]\s*([A-Za-z0-9!@#$%^&*()_+={}\[\]|\\:;\"'<>,.?/-]+)",
                description,
                re.IGNORECASE,
            )
            if pwd_match:
                archive_password = pwd_match.group(1).strip()
                if show_progress:
                    console.print(
                        "  [bold magenta]🔑 Soru açıklamasında arşiv şifresi bulundu (değer gizlendi)[/bold magenta]"
                    )

        final_downloaded: List[Path] = []
        for dl_path in downloaded:
            if is_supported_archive(dl_path):
                try:
                    extracted_files = _extract_archive(
                        dl_path,
                        dest_root,
                        delete_after=delete_archive,
                        password=archive_password,
                        limits=archive_limits,
                    )
                    final_downloaded.extend(extracted_files)
                    if show_progress:
                        console.print(f"  [green]✓ Extracted[/green] {_safe_terminal_text(dl_path.name)}")
                    if not delete_archive:
                        final_downloaded.append(dl_path)
                except Exception as exc:
                    final_downloaded.append(dl_path)
                    logger.error("Extraction failed for %s: %s", dl_path.name, redact_text(str(exc)))
                    if show_progress:
                        console.print(
                            f"  [red]✗ Extraction failed[/red] {_safe_terminal_text(dl_path.name)} — {_safe_terminal_text(exc)}"
                        )
            else:
                final_downloaded.append(dl_path)
        downloaded = final_downloaded

    # ── Description Update ────────────────────────────────────────────────────
    description = challenge.get("description")
    if description:
        try:
            _safe_update_challenge_description(dest_root, challenge_id, description)
        except Exception as exc:
            logger.error("Failed to safely update challenge description: %s", redact_text(str(exc)))

    return downloaded
