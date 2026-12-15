"""Read-only local diagnostics application service (`ctf doctor`)."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from ctfshitcli import __version__ as APP_VERSION
from ctfshitcli.exceptions import (
    CacheCorruptError,
    CacheIdentityMismatchError,
    CacheLockedError,
    CacheResourceLimitError,
    CacheValidationError,
    OfflineCacheError,
)
from ctfshitcli.models import DiagnosticCheck, DiagnosticSeverity, DoctorReport
from ctfshitcli.security import (
    parse_http_origin,
    read_safe_json_file,
    redact_text,
    supports_dir_fd,
)
from ctfshitcli.workspace_manager import (
    CHALLENGE_META_FILENAME,
    DEFAULT_FLAGS_CSV,
    DEFAULT_NOTES_DIR,
    MAX_CONFIG_JSON_BYTES,
    WORKSPACE_CONFIG_FILENAME,
)

if TYPE_CHECKING:
    from ctfshitcli.offline_cache import CacheLimits

_MAX_WORKSPACE_SEARCH_LEVELS = 128
_VERSION_PART_RE = re.compile(r"^(\d+)(.*)$")
_PRERELEASE_RE = re.compile(r"(?:a|b|rc|alpha|beta|dev|pre)\d*", re.IGNORECASE)


def probe_workspace_root(
    start: Optional[Path] = None,
    *,
    max_levels: int = _MAX_WORKSPACE_SEARCH_LEVELS,
) -> Tuple[Optional[Path], Optional[str]]:
    """
    Bounded read-only upward search for `.ctf_config.json`.

    Distinguishes a missing workspace outside a project (`(None, None)`) from a
    broken workspace where `.ctf_config.json` is a symlink, broken symlink, or
    non-regular file (`(None, error_message)`).
    """
    current = Path(start or Path.cwd()).resolve()
    for _ in range(max_levels):
        candidate = current / WORKSPACE_CONFIG_FILENAME
        if os.path.lexists(candidate):
            try:
                st = os.lstat(candidate)
            except OSError as exc:
                return None, f"Unable to inspect {candidate}: {redact_text(str(exc))}"
            if stat.S_ISLNK(st.st_mode):
                return None, f"Broken workspace config: symlink target is not permitted ({candidate})."
            if not stat.S_ISREG(st.st_mode):
                return None, f"Broken workspace config: non-regular target ({candidate})."
            return current, None
        parent = current.parent
        if parent == current:
            return None, None
        current = parent
    return None, None


def _parse_version_tuple(raw: str) -> Tuple[int, int, int, int]:
    """Extract `(major, minor, micro, release_rank)` with PEP 440 pre-release awareness."""
    parts: List[int] = []
    is_prerelease = False
    for segment in raw.strip().split(".")[:4]:
        match = _VERSION_PART_RE.match(segment)
        if not match:
            if _PRERELEASE_RE.search(segment):
                is_prerelease = True
            break
        parts.append(int(match.group(1)))
        suffix = match.group(2)
        if suffix and _PRERELEASE_RE.search(suffix):
            is_prerelease = True
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2], 0 if is_prerelease else 1)


def _dependency_floors(py_ver: Tuple[int, int, int]) -> Tuple[Tuple[str, str, Tuple[int, int, int, int]], ...]:
    if py_ver < (3, 10):
        aiohttp_min, aiohttp_str = (3, 13, 5, 1), "3.13.5"
        dotenv_min, dotenv_str = (1, 2, 1, 1), "1.2.1"
    else:
        aiohttp_min, aiohttp_str = (3, 14, 4, 1), "3.14.4"
        dotenv_min, dotenv_str = (1, 2, 2, 1), "1.2.2"
    return (
        ("aiohttp", aiohttp_str, aiohttp_min),
        ("python-dotenv", dotenv_str, dotenv_min),
        ("rich", "13.7.0", (13, 7, 0, 1)),
        ("pydantic", "2.4.0", (2, 4, 0, 1)),
        ("click", "8.1.0", (8, 1, 0, 1)),
        ("watchdog", "3.0.0", (3, 0, 0, 1)),
        ("yarl", "1.18.0", (1, 18, 0, 1)),
    )


def _check_app_version() -> DiagnosticCheck:
    import importlib.metadata as importlib_metadata

    dist_version: Optional[str] = None
    try:
        dist_version = importlib_metadata.version("csl-ctfshitcli")
    except importlib_metadata.PackageNotFoundError:
        dist_version = None

    if dist_version is None:
        return DiagnosticCheck(
            id="app_version",
            title="Application Version",
            severity=DiagnosticSeverity.WARNING,
            summary=f"ctfshitcli {APP_VERSION} running without installed 'csl-ctfshitcli' distribution metadata.",
            remediation="Install via 'pip install -e .' or a built wheel to verify distribution metadata.",
            details={"module_version": APP_VERSION, "distribution_version": None},
        )
    if dist_version != APP_VERSION:
        return DiagnosticCheck(
            id="app_version",
            title="Application Version",
            severity=DiagnosticSeverity.WARNING,
            summary=f"Version mismatch: module={APP_VERSION}, distribution={dist_version}.",
            remediation="Reinstall the package cleanly into the active virtual environment.",
            details={"module_version": APP_VERSION, "distribution_version": dist_version},
        )
    return DiagnosticCheck(
        id="app_version",
        title="Application Version",
        severity=DiagnosticSeverity.PASS,
        summary=f"csl-ctfshitcli {APP_VERSION} (module and package metadata match).",
        details={"module_version": APP_VERSION, "distribution_version": dist_version},
    )


def _check_python_runtime(py_ver: Tuple[int, int, int]) -> DiagnosticCheck:
    ver_str = f"{py_ver[0]}.{py_ver[1]}.{py_ver[2]}"
    if py_ver < (3, 9):
        return DiagnosticCheck(
            id="python_runtime",
            title="Python Runtime",
            severity=DiagnosticSeverity.FAIL,
            summary=f"Python {ver_str} is unsupported (requires >=3.9).",
            remediation="Upgrade to Python 3.10 or newer.",
            details={"python_version": ver_str, "supported": False, "eol_39": False},
        )
    if py_ver[:2] == (3, 9):
        return DiagnosticCheck(
            id="python_runtime",
            title="Python Runtime",
            severity=DiagnosticSeverity.WARNING,
            summary=f"Python {ver_str} is supported by policy (>=3.9) but Python 3.9 is upstream EOL.",
            remediation="Prefer Python 3.10+ for current upstream security fixes.",
            details={"python_version": ver_str, "supported": True, "eol_39": True},
        )
    return DiagnosticCheck(
        id="python_runtime",
        title="Python Runtime",
        severity=DiagnosticSeverity.PASS,
        summary=f"Python {ver_str} is supported.",
        details={"python_version": ver_str, "supported": True, "eol_39": False},
    )


def _check_runtime_dependencies(py_ver: Tuple[int, int, int]) -> DiagnosticCheck:
    import importlib.metadata as importlib_metadata

    missing: List[str] = []
    below_floor: List[str] = []
    installed_versions: Dict[str, Optional[str]] = {}

    for pkg, min_str, min_tuple in _dependency_floors(py_ver):
        try:
            ver = importlib_metadata.version(pkg)
        except importlib_metadata.PackageNotFoundError:
            missing.append(pkg)
            installed_versions[pkg] = None
            continue
        installed_versions[pkg] = ver
        if _parse_version_tuple(ver) < min_tuple:
            below_floor.append(f"{pkg}=={ver} (<{min_str})")

    if missing:
        return DiagnosticCheck(
            id="runtime_dependencies",
            title="Runtime Dependencies",
            severity=DiagnosticSeverity.FAIL,
            summary=f"Missing required runtime package(s): {', '.join(missing)}.",
            remediation="Reinstall csl-ctfshitcli dependencies in the active environment.",
            details={"missing": missing, "below_floor": below_floor},
        )
    if below_floor:
        return DiagnosticCheck(
            id="runtime_dependencies",
            title="Runtime Dependencies",
            severity=DiagnosticSeverity.WARNING,
            summary=f"Dependency version(s) below security floor: {', '.join(below_floor)}.",
            remediation="Upgrade affected packages to meet pyproject.toml security floors.",
            details={"missing": missing, "below_floor": below_floor},
        )
    return DiagnosticCheck(
        id="runtime_dependencies",
        title="Runtime Dependencies",
        severity=DiagnosticSeverity.PASS,
        summary=f"All {len(installed_versions)} required runtime dependencies meet security floors.",
        details={"checked": len(installed_versions)},
    )


def _check_dependency_limitations(py_ver: Tuple[int, int, int]) -> DiagnosticCheck:
    import importlib.util as importlib_util
    import sqlite3

    sqlite_ver = sqlite3.sqlite_version
    dir_fd_ok = supports_dir_fd()
    requests_installed = importlib_util.find_spec("requests") is not None
    notes: List[str] = []
    severity = DiagnosticSeverity.PASS

    if py_ver[:2] == (3, 9):
        severity = DiagnosticSeverity.WARNING
        notes.append("Python 3.9 upstream EOL advisories apply to legacy dependency pins.")
    if not dir_fd_ok:
        severity = DiagnosticSeverity.WARNING
        notes.append("Platform lacks POSIX dir_fd/O_NOFOLLOW support; fallback path checks apply.")
    if not requests_installed:
        notes.append("Optional legacy 'requests' package is not installed (standalone legacy templates require it).")

    summary = " ".join(notes) if notes else f"SQLite {sqlite_ver} and POSIX dir_fd protections available."
    return DiagnosticCheck(
        id="dependency_limitations",
        title="Environment Limitations",
        severity=severity,
        summary=summary,
        details={
            "sqlite_version": sqlite_ver,
            "posix_dir_fd_supported": dir_fd_ok,
            "python_39_eol_notice": py_ver[:2] == (3, 9),
            "requests_installed": requests_installed,
        },
    )


def _safe_origin_from_url(url: str) -> str:
    """Extract canonical non-secret `scheme://host:port` stripping any URL userinfo."""
    origin = parse_http_origin(url, allow_userinfo=True)
    return f"{origin.scheme}://{origin.host}:{origin.port}"


def validate_env_config_values(
    env_vals: Dict[str, Optional[str]],
) -> Tuple[List[str], List[str], Optional[str], Optional[str]]:
    """Validate `.env` settings without requiring API credentials.

    Returns `(errors, warnings, event_origin, event_name)`.
    """
    from ctfshitcli.config_validators import (
        validate_config_int_value,
        validate_ctf_name_value,
        validate_ctf_token_value,
        validate_ctf_url_value,
        validate_discord_include_flag_value,
        validate_discord_webhook_value,
        validate_flag_format_value,
        validate_llm_api_key_value,
        validate_log_level_value,
    )

    errors: List[str] = []
    warnings: List[str] = []
    expected_origin: Optional[str] = None
    event_name: Optional[str] = None

    has_url = bool((env_vals.get("CTF_URL") or "").strip())
    has_token = bool((env_vals.get("CTF_TOKEN") or "").strip())

    if has_url:
        try:
            clean_url = validate_ctf_url_value(env_vals["CTF_URL"])
            expected_origin = _safe_origin_from_url(clean_url)
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    else:
        warnings.append("CTF_URL is not set.")

    if has_token:
        try:
            validate_ctf_token_value(env_vals["CTF_TOKEN"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    else:
        warnings.append("CTF_TOKEN is not set (online CTFd API commands require a token).")

    if env_vals.get("CTF_NAME") is not None:
        try:
            cleaned_name = validate_ctf_name_value(env_vals["CTF_NAME"])
            event_name = redact_text(cleaned_name) if cleaned_name else None
        except ValueError as exc:
            errors.append(redact_text(str(exc)))

    for env_key, label, lo, hi in (
        ("POLL_INTERVAL", "POLL_INTERVAL", 5, 3600),
        ("API_TIMEOUT", "API_TIMEOUT", 1, 120),
        ("MAX_RETRIES", "MAX_RETRIES", 0, 10),
    ):
        raw_int = env_vals.get(env_key)
        if raw_int is not None and raw_int.strip() != "":
            try:
                validate_config_int_value(raw_int, label, min_value=lo, max_value=hi)
            except ValueError as exc:
                errors.append(redact_text(str(exc)))

    if env_vals.get("LOG_LEVEL"):
        try:
            validate_log_level_value(env_vals["LOG_LEVEL"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    if env_vals.get("DISCORD_WEBHOOK_URL"):
        try:
            validate_discord_webhook_value(env_vals["DISCORD_WEBHOOK_URL"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    if env_vals.get("DISCORD_INCLUDE_FLAG") not in (None, ""):
        try:
            validate_discord_include_flag_value(env_vals["DISCORD_INCLUDE_FLAG"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    if env_vals.get("FLAG_FORMAT"):
        try:
            validate_flag_format_value(env_vals["FLAG_FORMAT"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    if env_vals.get("LLM_API_KEY"):
        try:
            validate_llm_api_key_value(env_vals["LLM_API_KEY"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))

    return errors, warnings, expected_origin, event_name


def validate_workspace_config_dict(
    raw: Dict[str, Any],
) -> Tuple[List[str], List[str], Optional[str], Optional[str]]:
    """Validate `.ctf_config.json` dictionary without requiring API credentials.

    Returns `(errors, warnings, event_origin, event_name)`.
    """
    from ctfshitcli.config_validators import (
        validate_config_int_value,
        validate_ctf_name_value,
        validate_ctf_token_value,
        validate_ctf_url_value,
        validate_discord_include_flag_value,
        validate_discord_webhook_value,
        validate_flag_format_value,
        validate_llm_api_key_value,
        validate_log_level_value,
    )

    errors: List[str] = []
    warnings: List[str] = []
    expected_origin: Optional[str] = None
    event_name: Optional[str] = None

    if "ctf_url" in raw and raw["ctf_url"] is not None:
        try:
            clean_url = validate_ctf_url_value(raw["ctf_url"])
            expected_origin = _safe_origin_from_url(clean_url)
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    else:
        warnings.append("ctf_url is not configured.")

    if "ctf_token" in raw and raw["ctf_token"] not in (None, ""):
        try:
            validate_ctf_token_value(raw["ctf_token"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    else:
        warnings.append("ctf_token is not set (online CTFd API commands require a token).")

    for cfg_key, lo, hi in (("poll_interval", 5, 3600), ("api_timeout", 1, 120), ("max_retries", 0, 10)):
        if cfg_key in raw:
            if cfg_key == "max_retries" and raw[cfg_key] is False:
                warnings.append("Legacy boolean 'max_retries: false' detected; use integer 0 instead.")
            else:
                try:
                    validate_config_int_value(raw[cfg_key], cfg_key, min_value=lo, max_value=hi)
                except ValueError as exc:
                    errors.append(redact_text(str(exc)))

    if "log_level" in raw and raw["log_level"] is not None:
        try:
            validate_log_level_value(raw["log_level"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    if "ctf_name" in raw:
        try:
            cleaned_name = validate_ctf_name_value(raw["ctf_name"])
            event_name = redact_text(cleaned_name) if cleaned_name else None
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    if "discord_webhook_url" in raw:
        try:
            validate_discord_webhook_value(raw["discord_webhook_url"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    if "discord_include_flag" in raw and raw["discord_include_flag"] is not None:
        try:
            validate_discord_include_flag_value(raw["discord_include_flag"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    if "llm_api_key" in raw:
        try:
            validate_llm_api_key_value(raw["llm_api_key"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))
    if "flag_format" in raw:
        try:
            validate_flag_format_value(raw["flag_format"])
        except ValueError as exc:
            errors.append(redact_text(str(exc)))

    return errors, warnings, expected_origin, event_name


def _inspect_config_and_validity(
    *,
    cwd: Path,
    workspace_root: Optional[Path],
    env_path: Optional[Path],
) -> Tuple[DiagnosticCheck, DiagnosticCheck, Optional[str], Optional[Path]]:
    """Inspect config availability and validity without requiring credentials or mutating files."""
    from ctfshitcli.config_manager import _read_bounded_env_file

    target_source = "none"
    target_path: Optional[Path] = None
    effective_env_path: Optional[Path] = None

    if env_path is not None:
        target_source = "env"
        target_path = Path(env_path)
        effective_env_path = target_path
    elif workspace_root is not None:
        target_source = "workspace"
        target_path = workspace_root / WORKSPACE_CONFIG_FILENAME
    else:
        default_env = cwd / ".env"
        try:
            os.lstat(default_env)
            target_source = "env"
            target_path = default_env
            effective_env_path = default_env
        except FileNotFoundError:
            pass
        except OSError:
            target_source = "env"
            target_path = default_env
            effective_env_path = default_env

    if target_path is None:
        avail = DiagnosticCheck(
            id="config_availability",
            title="Configuration Availability",
            severity=DiagnosticSeverity.WARNING,
            summary="No .ctf_config.json workspace config or .env file found.",
            remediation="Run 'ctf init <url>' in a workspace or pass '--env <path>'.",
            details={"source": "none", "present": False},
        )
        valid = DiagnosticCheck(
            id="config_validity",
            title="Configuration Validity",
            severity=DiagnosticSeverity.NOT_APPLICABLE,
            summary="Skipped because no configuration file is present.",
        )
        return avail, valid, None, None

    try:
        st = os.lstat(target_path)
    except FileNotFoundError:
        avail = DiagnosticCheck(
            id="config_availability",
            title="Configuration Availability",
            severity=DiagnosticSeverity.FAIL if env_path is not None else DiagnosticSeverity.WARNING,
            summary=f"Configuration file not found: {target_path}",
            remediation="Provide a valid --env file or run 'ctf init <url>'.",
            details={"source": target_source, "present": False},
        )
        valid = DiagnosticCheck(
            id="config_validity",
            title="Configuration Validity",
            severity=DiagnosticSeverity.NOT_APPLICABLE,
            summary="Skipped because the configuration file does not exist.",
        )
        return avail, valid, None, effective_env_path
    except OSError as exc:
        avail = DiagnosticCheck(
            id="config_availability",
            title="Configuration Availability",
            severity=DiagnosticSeverity.FAIL,
            summary=f"Cannot inspect configuration file {target_path}: {redact_text(str(exc))}",
            details={"source": target_source, "present": False},
        )
        valid = DiagnosticCheck(
            id="config_validity",
            title="Configuration Validity",
            severity=DiagnosticSeverity.FAIL,
            summary=f"Configuration file is unreadable: {redact_text(str(exc))}",
        )
        return avail, valid, None, effective_env_path

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        avail = DiagnosticCheck(
            id="config_availability",
            title="Configuration Availability",
            severity=DiagnosticSeverity.FAIL,
            summary=f"Configuration path is a symlink or non-regular file: {target_path}",
            remediation="Replace with a regular file (chmod 600).",
            details={"source": target_source, "present": True, "regular": False},
        )
        valid = DiagnosticCheck(
            id="config_validity",
            title="Configuration Validity",
            severity=DiagnosticSeverity.FAIL,
            summary="Cannot validate unsafe symlink or non-regular configuration file.",
        )
        return avail, valid, None, effective_env_path

    if target_source == "env":
        try:
            env_vals = _read_bounded_env_file(target_path)
        except (FileNotFoundError, ValueError, OSError) as exc:
            avail = DiagnosticCheck(
                id="config_availability",
                title="Configuration Availability",
                severity=DiagnosticSeverity.FAIL,
                summary=f"Unable to read .env file: {redact_text(str(exc))}",
                details={"source": "env", "present": True},
            )
            valid = DiagnosticCheck(
                id="config_validity",
                title="Configuration Validity",
                severity=DiagnosticSeverity.FAIL,
                summary=f"Invalid .env file: {redact_text(str(exc))}",
            )
            return avail, valid, None, effective_env_path

        has_url = bool((env_vals.get("CTF_URL") or "").strip())
        has_token = bool((env_vals.get("CTF_TOKEN") or "").strip())
        has_llm = bool((env_vals.get("LLM_API_KEY") or "").strip())
        has_discord = bool((env_vals.get("DISCORD_WEBHOOK_URL") or "").strip())
        avail = DiagnosticCheck(
            id="config_availability",
            title="Configuration Availability",
            severity=DiagnosticSeverity.PASS,
            summary=f"Found .env configuration ({target_path.name}).",
            details={
                "source": "env",
                "present": True,
                "has_url": has_url,
                "has_token": has_token,
                "has_llm_key": has_llm,
                "has_discord_webhook": has_discord,
            },
        )

        errors, warnings, expected_origin, _ = validate_env_config_values(env_vals)
        if errors:
            valid = DiagnosticCheck(
                id="config_validity",
                title="Configuration Validity",
                severity=DiagnosticSeverity.FAIL,
                summary="; ".join(errors),
                remediation="Fix invalid fields in the .env file.",
            )
        elif warnings:
            valid = DiagnosticCheck(
                id="config_validity",
                title="Configuration Validity",
                severity=DiagnosticSeverity.WARNING,
                summary=" ".join(warnings),
                remediation="Set missing fields in .env if online CTFd access is needed.",
            )
        else:
            valid = DiagnosticCheck(
                id="config_validity",
                title="Configuration Validity",
                severity=DiagnosticSeverity.PASS,
                summary="Configuration fields in .env are valid.",
            )
        return avail, valid, expected_origin, effective_env_path

    # Workspace .ctf_config.json inspection
    try:
        raw = read_safe_json_file(target_path, max_bytes=MAX_CONFIG_JSON_BYTES)
    except (json.JSONDecodeError, ValueError, OSError) as exc:
        avail = DiagnosticCheck(
            id="config_availability",
            title="Configuration Availability",
            severity=DiagnosticSeverity.PASS,
            summary=f"Found workspace config {WORKSPACE_CONFIG_FILENAME}, but reading failed.",
            details={"source": "workspace", "present": True, "readable": False},
        )
        valid = DiagnosticCheck(
            id="config_validity",
            title="Configuration Validity",
            severity=DiagnosticSeverity.FAIL,
            summary=f"Malformed or unreadable {WORKSPACE_CONFIG_FILENAME}: {redact_text(str(exc))}",
            remediation=f"Repair {WORKSPACE_CONFIG_FILENAME} JSON manually or re-run 'ctf init --force <url>'.",
        )
        return avail, valid, None, effective_env_path

    if not isinstance(raw, dict):
        kind = "null" if raw is None else type(raw).__name__
        avail = DiagnosticCheck(
            id="config_availability",
            title="Configuration Availability",
            severity=DiagnosticSeverity.PASS,
            summary=f"Found workspace config {WORKSPACE_CONFIG_FILENAME}.",
            details={"source": "workspace", "present": True, "readable": True},
        )
        valid = DiagnosticCheck(
            id="config_validity",
            title="Configuration Validity",
            severity=DiagnosticSeverity.FAIL,
            summary=f"Invalid {WORKSPACE_CONFIG_FILENAME}: expected JSON object, got {kind}.",
            remediation=f"Replace {WORKSPACE_CONFIG_FILENAME} with a valid JSON object.",
        )
        return avail, valid, None, effective_env_path

    has_url = isinstance(raw.get("ctf_url"), str) and bool(raw.get("ctf_url", "").strip())
    has_token = isinstance(raw.get("ctf_token"), str) and bool(raw.get("ctf_token", "").strip())
    has_llm = isinstance(raw.get("llm_api_key"), str) and bool(raw.get("llm_api_key", "").strip())
    has_discord = isinstance(raw.get("discord_webhook_url"), str) and bool(raw.get("discord_webhook_url", "").strip())

    avail = DiagnosticCheck(
        id="config_availability",
        title="Configuration Availability",
        severity=DiagnosticSeverity.PASS,
        summary=f"Workspace config {WORKSPACE_CONFIG_FILENAME} is present and readable.",
        details={
            "source": "workspace",
            "present": True,
            "readable": True,
            "has_url": has_url,
            "has_token": has_token,
            "has_llm_key": has_llm,
            "has_discord_webhook": has_discord,
        },
    )

    errors, warnings, expected_origin, _ = validate_workspace_config_dict(raw)
    if errors:
        valid = DiagnosticCheck(
            id="config_validity",
            title="Configuration Validity",
            severity=DiagnosticSeverity.FAIL,
            summary="; ".join(errors),
            remediation=f"Fix invalid settings in {WORKSPACE_CONFIG_FILENAME}.",
        )
    elif warnings:
        valid = DiagnosticCheck(
            id="config_validity",
            title="Configuration Validity",
            severity=DiagnosticSeverity.WARNING,
            summary=" ".join(warnings),
            remediation="Set missing settings via 'ctf set' if needed.",
        )
    else:
        valid = DiagnosticCheck(
            id="config_validity",
            title="Configuration Validity",
            severity=DiagnosticSeverity.PASS,
            summary=f"Workspace config {WORKSPACE_CONFIG_FILENAME} is valid.",
        )
    return avail, valid, expected_origin, effective_env_path


def _check_filesystem_permissions(
    *,
    cwd: Path,
    workspace_root: Optional[Path],
    env_path: Optional[Path],
) -> DiagnosticCheck:
    failures: List[str] = []
    warnings: List[str] = []
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    is_posix = os.name == "posix"

    if not os.access(cwd, os.R_OK | os.X_OK):
        failures.append(f"Current directory is not readable/searchable: {cwd}")
    elif not os.access(cwd, os.W_OK):
        warnings.append(f"Current directory is read-only: {cwd}")

    def _inspect_regular_file(path: Path, label: str, *, check_private_mode: bool) -> None:
        if not os.path.lexists(path):
            return
        try:
            st = os.lstat(path)
        except OSError as exc:
            failures.append(f"Cannot stat {label}: {redact_text(str(exc))}")
            return
        if stat.S_ISLNK(st.st_mode):
            failures.append(f"Refusing symlink {label}: {path}")
            return
        if not stat.S_ISREG(st.st_mode):
            failures.append(f"Refusing non-regular {label}: {path}")
            return
        if st.st_nlink > 1:
            failures.append(f"Refusing hardlinked {label}: {path}")
            return
        if euid is not None and st.st_uid != euid:
            failures.append(f"Unexpected owner on {label}: {path}")
            return
        if not os.access(path, os.R_OK):
            failures.append(f"{label} is not readable: {path}")
        if check_private_mode and is_posix and (stat.S_IMODE(st.st_mode) & 0o077):
            warnings.append(
                f"{label} has group/world permissions ({oct(stat.S_IMODE(st.st_mode))}); recommend 0o600."
            )

    if env_path is not None:
        _inspect_regular_file(Path(env_path), Path(env_path).name, check_private_mode=True)

    if workspace_root is not None:
        if not os.access(workspace_root, os.R_OK | os.X_OK):
            failures.append(f"Workspace root is not readable/searchable: {workspace_root}")
        elif not os.access(workspace_root, os.W_OK):
            warnings.append(f"Workspace root is read-only: {workspace_root}")

        _inspect_regular_file(
            workspace_root / WORKSPACE_CONFIG_FILENAME,
            WORKSPACE_CONFIG_FILENAME,
            check_private_mode=True,
        )
        _inspect_regular_file(
            workspace_root / "ctf_cache.db",
            "ctf_cache.db",
            check_private_mode=True,
        )
        _inspect_regular_file(
            workspace_root / DEFAULT_FLAGS_CSV,
            DEFAULT_FLAGS_CSV,
            check_private_mode=False,
        )
        notes_dir = workspace_root / DEFAULT_NOTES_DIR
        try:
            st_notes = os.lstat(notes_dir)
            if stat.S_ISLNK(st_notes.st_mode) or not stat.S_ISDIR(st_notes.st_mode):
                failures.append(f"Unsafe notes directory (symlink or non-directory): {notes_dir}")
        except FileNotFoundError:
            pass
        except OSError as exc:
            failures.append(f"Cannot inspect notes directory: {redact_text(str(exc))}")

        local_chal = cwd / CHALLENGE_META_FILENAME
        if os.path.lexists(local_chal):
            _inspect_regular_file(local_chal, CHALLENGE_META_FILENAME, check_private_mode=False)

    if failures:
        return DiagnosticCheck(
            id="filesystem_permissions",
            title="Filesystem Permissions",
            severity=DiagnosticSeverity.FAIL,
            summary="; ".join(failures),
            remediation="Fix unsafe symlinks, hardlinks, ownership, or directory permissions manually.",
        )
    if warnings:
        return DiagnosticCheck(
            id="filesystem_permissions",
            title="Filesystem Permissions",
            severity=DiagnosticSeverity.WARNING,
            summary=" ".join(warnings),
            remediation="Run 'chmod 600' on sensitive workspace config/cache files if applicable.",
        )
    return DiagnosticCheck(
        id="filesystem_permissions",
        title="Filesystem Permissions",
        severity=DiagnosticSeverity.PASS,
        summary="Relevant local paths and workspace files have safe permissions.",
    )


def _check_cache(
    *,
    workspace_root: Optional[Path],
    expected_origin: Optional[str],
    cache_limits: Optional[CacheLimits],
) -> Tuple[DiagnosticCheck, DiagnosticCheck]:
    if workspace_root is None:
        return (
            DiagnosticCheck(
                id="cache_availability",
                title="Offline Cache Availability",
                severity=DiagnosticSeverity.NOT_APPLICABLE,
                summary="Skipped outside a CTF workspace.",
            ),
            DiagnosticCheck(
                id="cache_compatibility",
                title="Offline Cache Compatibility",
                severity=DiagnosticSeverity.NOT_APPLICABLE,
                summary="Skipped outside a CTF workspace.",
            ),
        )

    import sqlite3

    from ctfshitcli.offline_cache import CACHE_SCHEMA_VERSION, OfflineCache, get_cache_path

    db_path = get_cache_path(workspace_root)
    if not os.path.lexists(db_path):
        return (
            DiagnosticCheck(
                id="cache_availability",
                title="Offline Cache Availability",
                severity=DiagnosticSeverity.WARNING,
                summary="Offline cache 'ctf_cache.db' is not present.",
                remediation="Run 'ctf sync --offline' when ready to populate the local offline cache.",
                details={"present": False},
            ),
            DiagnosticCheck(
                id="cache_compatibility",
                title="Offline Cache Compatibility",
                severity=DiagnosticSeverity.NOT_APPLICABLE,
                summary="Skipped because 'ctf_cache.db' does not exist.",
            ),
        )

    cache_status = "ok"
    err_detail: Optional[str] = None
    meta = None
    in_query = False
    try:
        with OfflineCache(
            workspace_root,
            read_only=True,
            limits=cache_limits,
            expected_origin=expected_origin,
        ) as cache:
            in_query = True
            _, meta = cache.get_status_summary()
        cache_status = "empty" if meta.row_count == 0 else "ok"
    except CacheIdentityMismatchError as exc:
        cache_status = "identity_mismatch"
        err_detail = str(exc)
    except CacheResourceLimitError as exc:
        cache_status = "oversized"
        err_detail = str(exc)
    except CacheLockedError as exc:
        cache_status = "locked"
        err_detail = str(exc)
    except CacheCorruptError as exc:
        cache_status = "invalid_schema" if exc.reason == "invalid_schema" else "corrupt"
        err_detail = str(exc)
    except CacheValidationError as exc:
        err_detail = str(exc)
        if exc.reason in ("unsafe_path", "invalid_schema", "invalid_data"):
            cache_status = exc.reason
        elif in_query:
            cache_status = "invalid_data"
        else:
            cache_status = "unsafe_path"
    except (OfflineCacheError, sqlite3.DatabaseError) as exc:
        cache_status = "corrupt"
        err_detail = str(exc)
    except OSError as exc:
        cache_status = "unsafe_path"
        err_detail = str(exc)

    if cache_status == "identity_mismatch":
        avail = DiagnosticCheck(
            id="cache_availability",
            title="Offline Cache Availability",
            severity=DiagnosticSeverity.PASS,
            summary="Offline cache 'ctf_cache.db' exists on disk.",
            details={"present": True, "status": cache_status},
        )
        compat = DiagnosticCheck(
            id="cache_compatibility",
            title="Offline Cache Compatibility",
            severity=DiagnosticSeverity.FAIL,
            summary=redact_text(err_detail or "Offline cache belongs to a different event origin."),
            remediation="Back up or remove ctf_cache.db (and -wal/-shm sidecars) before running 'ctf sync --offline'.",
            details={"status": cache_status},
        )
        return avail, compat

    if cache_status in ("unsafe_path", "oversized", "locked", "corrupt", "invalid_schema", "invalid_data"):
        err_msg = redact_text(err_detail or f"Offline cache error: {cache_status}")
        avail = DiagnosticCheck(
            id="cache_availability",
            title="Offline Cache Availability",
            severity=DiagnosticSeverity.FAIL,
            summary=err_msg,
            remediation="Inspect or remove the damaged ctf_cache.db manually and re-sync.",
            details={"present": True, "status": cache_status},
        )
        compat = DiagnosticCheck(
            id="cache_compatibility",
            title="Offline Cache Compatibility",
            severity=DiagnosticSeverity.FAIL,
            summary=f"Cache compatibility check failed ({cache_status}): {err_msg}",
            remediation="Back up or remove ctf_cache.db (and sidecars) before running 'ctf sync --offline'.",
            details={"status": cache_status},
        )
        return avail, compat

    if meta is None:
        return (
            DiagnosticCheck(
                id="cache_availability",
                title="Offline Cache Availability",
                severity=DiagnosticSeverity.FAIL,
                summary="Offline cache inspection returned no metadata.",
            ),
            DiagnosticCheck(
                id="cache_compatibility",
                title="Offline Cache Compatibility",
                severity=DiagnosticSeverity.FAIL,
                summary="Offline cache metadata is unavailable.",
            ),
        )

    if cache_status == "empty":
        avail = DiagnosticCheck(
            id="cache_availability",
            title="Offline Cache Availability",
            severity=DiagnosticSeverity.WARNING,
            summary="Offline cache exists but contains 0 cached challenges.",
            remediation="Run 'ctf sync --offline' to populate cached challenges.",
            details={"present": True, "row_count": 0, "is_stale": meta.is_stale},
        )
    elif meta.is_stale:
        avail = DiagnosticCheck(
            id="cache_availability",
            title="Offline Cache Availability",
            severity=DiagnosticSeverity.WARNING,
            summary=f"Offline cache has {meta.row_count} challenge(s) but is stale (synced {meta.last_sync_at or 'unknown'}).",
            remediation="Run 'ctf sync --offline' to refresh local cache data.",
            details={"present": True, "row_count": meta.row_count, "is_stale": True, "last_sync_at": meta.last_sync_at},
        )
    else:
        avail = DiagnosticCheck(
            id="cache_availability",
            title="Offline Cache Availability",
            severity=DiagnosticSeverity.PASS,
            summary=f"Offline cache is fresh with {meta.row_count} challenge(s).",
            details={"present": True, "row_count": meta.row_count, "is_stale": False, "last_sync_at": meta.last_sync_at},
        )

    if meta.is_legacy:
        compat = DiagnosticCheck(
            id="cache_compatibility",
            title="Offline Cache Compatibility",
            severity=DiagnosticSeverity.WARNING,
            summary="Legacy cache detected without verified event provenance (cache_meta absent).",
            remediation="Run 'ctf sync --offline' to record verified event provenance.",
            details={"is_legacy": True, "team_state": meta.team_state},
        )
    elif meta.schema_version != CACHE_SCHEMA_VERSION:
        compat = DiagnosticCheck(
            id="cache_compatibility",
            title="Offline Cache Compatibility",
            severity=DiagnosticSeverity.FAIL,
            summary=(
                f"Unsupported cache schema_version {meta.schema_version!r} "
                f"(expected {CACHE_SCHEMA_VERSION!r})."
            ),
            remediation="Back up or remove ctf_cache.db (and sidecars) before running 'ctf sync --offline'.",
            details={
                "status": "invalid_schema",
                "is_legacy": False,
                "schema_version": meta.schema_version,
            },
        )
    else:
        compat = DiagnosticCheck(
            id="cache_compatibility",
            title="Offline Cache Compatibility",
            severity=DiagnosticSeverity.PASS,
            summary=(
                f"Cache schema v{meta.schema_version} compatible "
                f"(origin: {meta.event_origin or 'unknown'}, team_state: {meta.team_state})."
            ),
            details={
                "is_legacy": False,
                "schema_version": meta.schema_version,
                "event_origin": meta.event_origin,
                "team_state": meta.team_state,
            },
        )
    return avail, compat


def run_local_diagnostics(
    *,
    cwd: Optional[Path] = None,
    env_path: Optional[Path] = None,
    cache_limits: Optional[CacheLimits] = None,
    python_version_info: Optional[Tuple[int, int, int]] = None,
) -> DoctorReport:
    """Run read-only local diagnostics without network access or filesystem writes."""
    resolved_cwd = Path(cwd or Path.cwd()).resolve()
    py_ver = python_version_info if python_version_info is not None else sys.version_info[:3]

    workspace_root, ws_error = probe_workspace_root(resolved_cwd)

    if ws_error is not None:
        ws_check = DiagnosticCheck(
            id="workspace_discovery",
            title="Workspace Discovery",
            severity=DiagnosticSeverity.FAIL,
            summary=ws_error,
            remediation="Remove or replace the broken .ctf_config.json target manually.",
            details={"found": False, "broken": True},
        )
    elif workspace_root is not None:
        ws_check = DiagnosticCheck(
            id="workspace_discovery",
            title="Workspace Discovery",
            severity=DiagnosticSeverity.PASS,
            summary=f"Workspace discovered at {workspace_root}.",
            details={"found": True, "workspace_root": str(workspace_root)},
        )
    else:
        ws_check = DiagnosticCheck(
            id="workspace_discovery",
            title="Workspace Discovery",
            severity=DiagnosticSeverity.WARNING,
            summary="No CTF workspace found in current directory or ancestors.",
            remediation="Run 'ctf init <url>' in a project directory or change into an existing workspace.",
            details={"found": False, "broken": False},
        )

    cfg_avail, cfg_valid, expected_origin, effective_env_path = _inspect_config_and_validity(
        cwd=resolved_cwd,
        workspace_root=workspace_root,
        env_path=env_path,
    )
    fs_check = _check_filesystem_permissions(
        cwd=resolved_cwd,
        workspace_root=workspace_root,
        env_path=effective_env_path,
    )
    cache_avail, cache_compat = _check_cache(
        workspace_root=workspace_root,
        expected_origin=expected_origin,
        cache_limits=cache_limits,
    )

    checks: Tuple[DiagnosticCheck, ...] = (
        _check_app_version(),
        _check_python_runtime(py_ver),
        _check_runtime_dependencies(py_ver),
        _check_dependency_limitations(py_ver),
        ws_check,
        cfg_avail,
        cfg_valid,
        fs_check,
        cache_avail,
        cache_compat,
    )

    counts = {"pass": 0, "warning": 0, "fail": 0, "not_applicable": 0}
    warnings: List[str] = []
    errors: List[str] = []
    for chk in checks:
        if chk.severity == DiagnosticSeverity.PASS:
            counts["pass"] += 1
        elif chk.severity == DiagnosticSeverity.WARNING:
            counts["warning"] += 1
            warnings.append(f"{chk.id}: {redact_text(chk.summary)}")
        elif chk.severity == DiagnosticSeverity.FAIL:
            counts["fail"] += 1
            errors.append(f"{chk.id}: {redact_text(chk.summary)}")
        else:
            counts["not_applicable"] += 1

    if counts["fail"] > 0:
        overall = "error"
        exit_code = 1
    elif counts["warning"] > 0:
        overall = "warning"
        exit_code = 0
    else:
        overall = "ok"
        exit_code = 0

    return DoctorReport(
        overall_status=overall,
        exit_code=exit_code,
        app_version=APP_VERSION,
        python_version=f"{py_ver[0]}.{py_ver[1]}.{py_ver[2]}",
        cwd=resolved_cwd,
        workspace_root=workspace_root,
        checks=checks,
        counts=counts,
        warnings=tuple(warnings),
        errors=tuple(errors),
    )
