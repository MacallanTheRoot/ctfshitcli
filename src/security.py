"""
Shared security helpers for credential redaction, safe JSON config storage,
workspace path containment, and HTTP origin/webhook validation.

Uses Python 3.9+ standard library plus `yarl` for dual-parser HTTP origin validation.
"""

from __future__ import annotations

import errno
import ipaddress
import json
import logging
import os
import re
import secrets
import stat
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, List, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from yarl import URL

REDACTED_PLACEHOLDER = "[REDACTED]"

SENSITIVE_CONFIG_FIELDS = frozenset(
    {
        "ctf_token",
        "llm_api_key",
        "discord_webhook_url",
    }
)

SENSITIVE_CONFIG_ALIASES = frozenset(
    {
        "token",
        "ctf_token",
        "llm",
        "llm_api_key",
        "discord",
        "discord_webhook_url",
    }
)

_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "key",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "auth",
        "secret",
        "password",
        "passwd",
        "sig",
        "signature",
        "webhook",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "x-goog-signature",
        "x-goog-credential",
    }
)

_DISCORD_WEBHOOK_PATH_RE = re.compile(r"^/api(?:/v\d+)?/webhooks/\d+/.+")

# Linear-time patterns (no nested quantifiers) to prevent ReDoS on arbitrary log text.
_DISCORD_WEBHOOK_URL_RE = re.compile(
    r"https?://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d+/[^\s'\"<>()\[\]{}]+"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)(['\"]?authorization['\"]?\s*[:=]\s*['\"]?(?:token|bearer|basic)\s+)([^\s'\",;}\]]+)"
)
_AUTH_SCHEME_TOKEN_RE = re.compile(
    r"(?i)\b(token|bearer)\s+((?:ctfd_|aiza)[^\s'\",;}\]]+)"
)
_CTFD_TOKEN_RE = re.compile(r"\bctfd_[^\s'\"<>()\[\]{},;]+")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{10,}\b")
_SENSITIVE_QUERY_PARAM_RE = re.compile(
    r"(?i)([?&](?:key|api_key|apikey|token|access_token|auth|secret|password|passwd|sig|signature|webhook|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|x-goog-credential)=)([^&#\s'\"<>]+)"
)
_URL_USERINFO_RE = re.compile(r"(?i)((?:https?|ftp|ftps|ws|wss)://)([^/\s?#'\"<>]+)@")
_STRUCTURED_KV_RE = re.compile(
    r"(?i)\b(ctf_token|llm_api_key|discord_webhook_url|api_token|api_key|webhook_url|x-goog-api-key)"
    r"(\s*[:=]\s*)(?:'[^']*'|\"[^\"]*\"|[^\s,;}\]]+)"
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def is_sensitive_config_key(key: str) -> bool:
    """Return True if `key` (canonical or alias) refers to a credential field."""
    normalized = str(key).strip().lower().replace("-", "_")
    return normalized in SENSITIVE_CONFIG_ALIASES


def redact_value(value: object, *, empty_placeholder: str = "<not set>") -> str:
    """Return an unambiguous redaction placeholder for non-empty secret values."""
    if value is None or value == "<not set>":
        return empty_placeholder
    if isinstance(value, str) and value.strip() == "":
        return empty_placeholder
    return REDACTED_PLACEHOLDER


def strip_control_chars(text: str) -> str:
    """Strip C0, DEL, and C1 terminal control characters from text."""
    return "".join(
        ch for ch in str(text) if not (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F)
    )


def _redact_authority_userinfo(raw: str) -> str:
    """Redact all userinfo up to the last '@' in an authority segment."""
    if raw.startswith("//"):
        prefix = "//"
        body = raw[2:]
    elif "://" in raw:
        idx = raw.index("://") + 3
        prefix = raw[:idx]
        body = raw[idx:]
    else:
        prefix = ""
        body = raw

    cut = len(body)
    for sep in ("/", "?", "#"):
        pos = body.find(sep)
        if pos != -1 and pos < cut:
            cut = pos
    authority = body[:cut]
    rest = body[cut:]
    if "@" in authority:
        _, host_part = authority.rsplit("@", 1)
        return f"{prefix}{REDACTED_PLACEHOLDER}@{host_part}{rest}"
    return raw


def sanitize_url(url: str) -> str:
    """Redact credentials, webhook secrets, and sensitive query parameters in a URL."""
    raw = str(url).strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        if not parsed.netloc and "@" in raw.split("/", 1)[0]:
            head, rest = raw.split("/", 1)[0].rsplit("@", 1)
            suffix = raw[len(raw.split("/", 1)[0]) :]
            if ":" in head or not parsed.scheme:
                return redact_text(f"{REDACTED_PLACEHOLDER}@{rest}{suffix}")

        host = (parsed.hostname or "").lower()
        if host.endswith(("discord.com", "discordapp.com")) and _DISCORD_WEBHOOK_PATH_RE.match(parsed.path or ""):
            return REDACTED_PLACEHOLDER

        netloc = parsed.netloc
        if "@" in netloc or parsed.username is not None or parsed.password is not None:
            if parsed.hostname is not None:
                host_part = parsed.hostname
                if ":" in host_part and not host_part.startswith("["):
                    host_part = f"[{host_part}]"
                port_part = f":{parsed.port}" if parsed.port is not None else ""
                netloc = f"{REDACTED_PLACEHOLDER}@{host_part}{port_part}"
            else:
                _, host_part = netloc.rsplit("@", 1)
                netloc = f"{REDACTED_PLACEHOLDER}@{host_part}"

        query = parsed.query
        if query:
            pairs = parse_qsl(query, keep_blank_values=True)
            sanitized_pairs = [
                (k, REDACTED_PLACEHOLDER if k.lower() in _SENSITIVE_QUERY_KEYS else v)
                for k, v in pairs
            ]
            query = urlencode(sanitized_pairs, safe="[]")

        return urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))
    except ValueError:
        return redact_text(_redact_authority_userinfo(raw))


def redact_text(text: str, *, extra_secrets: Iterable[str] = ()) -> str:
    """Sanitize known credential formats and explicit secret strings from text."""
    result = str(text)
    if not result:
        return result

    secrets_list = sorted({s for s in extra_secrets if isinstance(s, str) and s}, key=len, reverse=True)
    for secret in secrets_list:
        if secret in result:
            result = result.replace(secret, REDACTED_PLACEHOLDER)

    result = _DISCORD_WEBHOOK_URL_RE.sub(REDACTED_PLACEHOLDER, result)
    result = _AUTH_HEADER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    result = _AUTH_SCHEME_TOKEN_RE.sub(rf"\1 {REDACTED_PLACEHOLDER}", result)
    result = _CTFD_TOKEN_RE.sub(REDACTED_PLACEHOLDER, result)
    result = _GOOGLE_API_KEY_RE.sub(REDACTED_PLACEHOLDER, result)
    result = _SENSITIVE_QUERY_PARAM_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    result = _URL_USERINFO_RE.sub(rf"\1{REDACTED_PLACEHOLDER}@", result)
    result = _STRUCTURED_KV_RE.sub(rf"\1\2{REDACTED_PLACEHOLDER}", result)
    return result


class CredentialRedactionFilter(logging.Filter):
    """Logging filter that redacts known credential patterns from messages and tracebacks."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)

        redacted_msg = redact_text(rendered)
        if redacted_msg != rendered:
            record.msg = redacted_msg
            record.args = None

        if isinstance(record.exc_text, str) and record.exc_text:
            redacted_exc = redact_text(record.exc_text)
            if redacted_exc != record.exc_text:
                record.exc_text = redacted_exc

        if record.exc_info:
            formatted_exc = "".join(traceback.format_exception(*record.exc_info)).rstrip("\n")
            redacted_exc = redact_text(formatted_exc)
            if redacted_exc != formatted_exc:
                record.exc_text = redacted_exc
                record.exc_info = None

        if isinstance(record.stack_info, str) and record.stack_info:
            record.stack_info = redact_text(record.stack_info)

        return True


class RedactingFormatter(logging.Formatter):
    """Defense-in-depth formatter that redacts final formatted log lines."""

    def format(self, record: logging.LogRecord) -> str:
        return redact_text(super().format(record))


def _assert_safe_regular_target(target_path: Path) -> None:
    """Reject symlinks and non-regular files at `target_path` when it exists."""
    try:
        st = os.lstat(target_path)
    except FileNotFoundError:
        return

    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing to access symlink target: {target_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing to access non-regular file: {target_path}")


def write_secure_json_file(target_path: Path, data: Any, *, mode: int = 0o600) -> None:
    """
    Atomically write JSON data to `target_path` with restrictive permissions (`0o600` on POSIX).

    Refuses symlinks and non-regular destination files without modifying them.
    """
    payload = json.dumps(data, indent=2)
    parent = target_path.parent
    if not parent.is_dir():
        raise FileNotFoundError(f"Parent directory does not exist: {parent}")

    _assert_safe_regular_target(target_path)

    tmp_path = parent / f".{target_path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    try:
        fd = os.open(tmp_path, flags, mode)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())

        _assert_safe_regular_target(target_path)
        os.replace(tmp_path, target_path)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def read_safe_json_file(target_path: Path) -> Any:
    """Read and parse a regular JSON file, rejecting symlinks and special files."""
    if not os.path.lexists(target_path):
        raise FileNotFoundError(f"File not found: {target_path}")

    _assert_safe_regular_target(target_path)

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if o_nofollow:
        try:
            fd = os.open(target_path, os.O_RDONLY | o_nofollow)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing to read symlink target: {target_path}") from exc
            raise
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing to read non-regular file: {target_path}")
            return json.load(handle)

    with open(target_path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def validate_challenge_path_parts(challenge_path: str) -> List[str]:
    """
    Validate and normalize a slash-separated `<category>/<name>` challenge path.

    Rejects empty/control/backslash/absolute/drive-prefixed paths and `.` or `..`
    traversal segments while preserving legitimate spaces, Unicode, and punctuation.
    """
    if not isinstance(challenge_path, str):
        raise ValueError("Challenge path must be a string.")

    if not challenge_path or not challenge_path.strip():
        raise ValueError("Challenge path must not be empty.")

    if "\x00" in challenge_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in challenge_path):
        raise ValueError(f"Challenge path contains invalid control characters: {challenge_path!r}")

    if "\\" in challenge_path:
        raise ValueError(f"Challenge path must use '/' separators, not backslashes: {challenge_path!r}")

    if challenge_path.startswith("/") or _WINDOWS_DRIVE_RE.match(challenge_path):
        raise ValueError(f"Challenge path must be relative to the workspace: {challenge_path!r}")

    raw_segments = challenge_path.split("/")
    if any(seg == "" for seg in raw_segments):
        raise ValueError(f"Challenge path contains empty path segments: {challenge_path!r}")

    normalized_parts: List[str] = []
    for idx, seg in enumerate(raw_segments):
        stripped = seg.strip()
        if not stripped or seg in (".", "..") or stripped in (".", ".."):
            raise ValueError(f"Challenge path contains unsafe segment {seg!r}: {challenge_path!r}")

        if idx == 0:
            norm = stripped.lower()
        else:
            norm = stripped.lower().replace(" ", "-")

        if norm in (".", "..") or not norm:
            raise ValueError(f"Challenge path contains unsafe segment {seg!r}: {challenge_path!r}")

        normalized_parts.append(norm)

    if len(normalized_parts) < 2:
        raise ValueError(f"Challenge path must be 'category/name', got: '{challenge_path}'")

    return normalized_parts


def ensure_contained_path(root: Path, target: Path, *, allow_equal: bool = False) -> Path:
    """
    Verify using component-aware `Path.relative_to()` that `target` resolves inside `root`.
    """
    root_resolved = Path(root).resolve()
    target_resolved = Path(target).resolve()
    try:
        rel = target_resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(
            f"Path escapes workspace root {root_resolved}: {target_resolved}"
        ) from exc

    if not allow_equal and rel == Path("."):
        raise ValueError(f"Target path must be a child inside workspace root {root_resolved}")

    return target_resolved


def supports_dir_fd() -> bool:
    """Return True when the platform supports dir_fd + O_DIRECTORY + O_NOFOLLOW."""
    return (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and os.mkdir in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.unlink in os.supports_dir_fd
        and os.rename in os.supports_dir_fd
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
    )


def ensure_safe_workspace_subdirs(root: Path, parts: Iterable[str]) -> Tuple[Path, int]:
    """
    Traverse and create subdirectories under `root` using `dir_fd` + `O_NOFOLLOW | O_DIRECTORY`.

    Caller MUST close the returned file descriptor.
    """
    root_resolved = Path(root).resolve()
    o_dir = getattr(os, "O_DIRECTORY")
    o_nofollow = getattr(os, "O_NOFOLLOW")
    cur_fd = os.open(root_resolved, os.O_RDONLY | o_dir | o_nofollow)
    cur_path = root_resolved
    try:
        for seg in parts:
            cur_path = cur_path / seg
            try:
                os.mkdir(seg, 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                next_fd = os.open(seg, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(
                        f"Unsafe or non-directory workspace component at {cur_path}"
                    ) from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_path, cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _assert_safe_regular_at_fd(dir_fd: int, filename: str) -> None:
    """Reject symlinks and non-regular files at `filename` inside `dir_fd` when present."""
    try:
        st = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return

    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing to access symlink target '{filename}'")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing to access non-regular file '{filename}'")


def write_regular_file_at_fd(
    dir_fd: int,
    filename: str,
    content: str,
    *,
    exclusive: bool = False,
) -> bool:
    """
    Safely write UTF-8 text to `filename` inside `dir_fd` without following symlinks
    or modifying hardlinked external files in place.

    Returns True if written, False if `exclusive=True` and the file already existed.
    """
    o_nofollow = getattr(os, "O_NOFOLLOW")
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    if exclusive:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | o_nonblock
        try:
            fd = os.open(filename, flags, 0o644, dir_fd=dir_fd)
        except FileExistsError:
            return False
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO):
                raise ValueError(f"Refusing to write unsafe target '{filename}'") from exc
            raise

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing to write non-regular file '{filename}'")
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                fd = -1
                handle.write(content)
                handle.flush()
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        return True

    _assert_safe_regular_at_fd(dir_fd, filename)
    tmp_name = f".{filename}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | o_nonblock
    fd = -1
    tmp_created = False
    try:
        fd = os.open(tmp_name, flags, 0o644, dir_fd=dir_fd)
        tmp_created = True
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())

        _assert_safe_regular_at_fd(dir_fd, filename)
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_created = False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_created:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass

    return True


def write_text_file_atomic(target_path: Path, content: str, *, mode: int = 0o644) -> None:
    """Atomically write UTF-8 text to `target_path`, breaking hardlinks and rejecting symlinks."""
    parent = target_path.parent
    if not parent.is_dir():
        raise FileNotFoundError(f"Parent directory does not exist: {parent}")

    _assert_safe_regular_target(target_path)
    tmp_path = parent / f".{target_path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    try:
        fd = os.open(tmp_path, flags, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())

        _assert_safe_regular_target(target_path)
        os.replace(tmp_path, target_path)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


# ─── HTTP Origin & URL Validation ────────────────────────────────────────────

_DEFAULT_HTTP_PORTS = {"http": 80, "https": 443}
_IPV4_NUMERIC_LABEL_RE = re.compile(r"^(?:\d+|0x[0-9a-f]+)$", re.IGNORECASE)
_DISCORD_WEBHOOK_HOSTS = frozenset(
    {
        "discord.com",
        "discordapp.com",
        "canary.discord.com",
        "ptb.discord.com",
    }
)
_DISCORD_WEBHOOK_STRICT_PATH_RE = re.compile(r"^/api(?:/v\d+)?/webhooks/\d+/[A-Za-z0-9._-]+$")
_SENSITIVE_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog"})
_LINK_LOCAL_V4_NET = ipaddress.ip_network("169.254.0.0/16")
_LINK_LOCAL_V6_NET = ipaddress.ip_network("fe80::/10")
_AWS_METADATA_V6 = ipaddress.ip_address("fd00:ec2::254")


@dataclass(frozen=True)
class HttpOrigin:
    """Canonical HTTP(S) origin `(scheme, host, port)`."""

    scheme: str
    host: str
    port: int


def _canonicalize_host(raw_host: str) -> str:
    host = raw_host.strip().rstrip(".").lower()
    if not host:
        raise ValueError("URL host must not be empty.")
    if "%" in host or "\\" in host or any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in host):
        raise ValueError("URL host contains unsafe characters.")

    parts = host.split(".")
    if any(part == "" for part in parts):
        raise ValueError("URL host contains empty labels.")

    # Validate canonical IPv4/IPv6 literals first (Python 3.9.5+ rejects octal/hex/short IPv4).
    try:
        ip = ipaddress.ip_address(host)
        return ip.compressed
    except ValueError:
        pass

    # Reject non-canonical or mixed-radix IPv4 aliases (e.g. 2130706433, 0177.0.0.1, 127.0.0.0x1, 169.254.0xa9fe).
    if (1 <= len(parts) <= 4 and all(_IPV4_NUMERIC_LABEL_RE.match(part) for part in parts)) or all(
        part.isdigit() for part in parts
    ):
        raise ValueError("Non-canonical numeric IPv4 host is not permitted.")

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid IDNA hostname.") from exc

    if not ascii_host or any(ch.isspace() or ch in "/\\@?#%" for ch in ascii_host):
        raise ValueError("URL host contains invalid characters.")
    return ascii_host


def parse_http_origin(url: str, *, allow_userinfo: bool = False) -> HttpOrigin:
    """
    Parse and validate an HTTP/HTTPS URL into a canonical `HttpOrigin`.

    Uses both `urllib.parse.urlsplit` and `yarl.URL` to reject parser differentials.
    """
    if not isinstance(url, str):
        raise ValueError("URL must be a string.")
    raw = url.strip()
    if not raw:
        raise ValueError("URL must not be empty.")
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or ch.isspace() for ch in raw):
        raise ValueError("URL contains whitespace or control characters.")

    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_HTTP_PORTS:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("URL must include a valid host.")
    if "\\" in parsed.netloc:
        raise ValueError("URL authority must not contain backslashes.")

    if not allow_userinfo and (
        "@" in parsed.netloc or parsed.username is not None or parsed.password is not None
    ):
        raise ValueError("Embedded URL credentials are not permitted.")

    port = parsed.port if parsed.port is not None else _DEFAULT_HTTP_PORTS[scheme]
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid URL port: {port}")

    canon_host = _canonicalize_host(parsed.hostname)

    try:
        yarl_url = URL(raw)
    except Exception as exc:
        raise ValueError("Malformed URL.") from exc

    if (yarl_url.scheme or "").lower() != scheme:
        raise ValueError("URL scheme parser mismatch.")
    if not allow_userinfo and (yarl_url.raw_user is not None or yarl_url.raw_password is not None):
        raise ValueError("Embedded URL credentials are not permitted.")
    yarl_host = yarl_url.host
    if not yarl_host:
        raise ValueError("URL host parser mismatch.")
    if _canonicalize_host(yarl_host) != canon_host:
        raise ValueError("URL host parser mismatch.")
    yarl_port = yarl_url.port if yarl_url.port is not None else _DEFAULT_HTTP_PORTS[scheme]
    if yarl_port != port:
        raise ValueError("URL port parser mismatch.")

    return HttpOrigin(scheme=scheme, host=canon_host, port=port)


def is_loopback_host(host: str) -> bool:
    """Return True when canonical `host` is a loopback hostname or IP literal."""
    norm = host.strip().lower()
    if norm == "localhost" or norm.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(norm)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    return bool(mapped is not None and mapped.is_loopback)


def is_sensitive_local_host(host: str, *, allow_loopback: bool) -> bool:
    """Return True if `host` targets metadata, link-local, unspecified, or disallowed loopback addresses."""
    norm = host.strip().lower()
    if norm in _SENSITIVE_METADATA_HOSTS:
        return True

    if not allow_loopback and is_loopback_host(norm):
        return True

    try:
        ip = ipaddress.ip_address(norm)
    except ValueError:
        return False
    if ip.is_unspecified or ip.is_link_local or ip == _AWS_METADATA_V6:
        return True

    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        if mapped.is_unspecified or mapped in _LINK_LOCAL_V4_NET:
            return True
        if not allow_loopback and mapped.is_loopback:
            return True

    if isinstance(ip, ipaddress.IPv4Address) and ip in _LINK_LOCAL_V4_NET:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip in _LINK_LOCAL_V6_NET:
        return True

    return False


def validate_discord_webhook_url(url: str) -> str:
    """Validate that `url` is a clean HTTPS Discord incoming webhook URL."""
    if not isinstance(url, str):
        raise ValueError("discord_webhook_url must be a valid HTTPS Discord webhook URL (value redacted)")
    cleaned = url.strip().rstrip("/")
    if not cleaned or any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or ch.isspace() for ch in cleaned):
        raise ValueError("discord_webhook_url must be a valid HTTPS Discord webhook URL (value redacted)")
    try:
        origin = parse_http_origin(cleaned, allow_userinfo=False)
    except ValueError as exc:
        raise ValueError(
            "discord_webhook_url must be a valid HTTPS Discord webhook URL (value redacted)"
        ) from exc

    parsed = urlsplit(cleaned)
    if (
        origin.scheme != "https"
        or origin.port != 443
        or origin.host not in _DISCORD_WEBHOOK_HOSTS
        or parsed.fragment
        or ".." in (parsed.path or "").split("/")
        or not _DISCORD_WEBHOOK_STRICT_PATH_RE.match(parsed.path or "")
    ):
        raise ValueError(
            "discord_webhook_url must be a valid HTTPS Discord webhook URL (value redacted)"
        )
    return cleaned
