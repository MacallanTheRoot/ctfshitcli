"""Local workspace profile organization service (`T6.6`).

Organizes named local workspace references and non-sensitive preferences in a
bounded `0o600` JSON registry (`profiles.json`). Never copies credentials,
tokens, API keys, webhooks, or flags into the registry and never performs
network operations or deletes workspace data.
"""

from __future__ import annotations

import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ctfshitcli.models import (
    LocalProfileEntry,
    ProfileInspection,
    ProfileLimits,
    ProfileListResult,
    ProfileOperationResult,
)
from ctfshitcli.security import (
    directory_write_lock,
    parse_http_origin,
    read_safe_json_file,
    redact_text,
    write_secure_json_file,
)
from ctfshitcli.workspace_manager import (
    MAX_CONFIG_JSON_BYTES,
    WORKSPACE_CONFIG_FILENAME,
    find_workspace_root,
)

PROFILE_SCHEMA_VERSION = "1.0"
_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FORBIDDEN_PROFILE_KEYS = frozenset(
    {
        "ctf_token",
        "api_token",
        "token",
        "llm_api_key",
        "discord_webhook_url",
        "password",
        "secret",
        "flag",
        "authorization",
    }
)
_ALLOWED_ENTRY_KEYS = frozenset(
    {"name", "workspace_path", "description", "default_flat", "created_at", "updated_at"}
)


def _has_control_or_surrogate(text: str) -> bool:
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return True
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def get_default_profiles_path() -> Path:
    """Return the default user-local `profiles.json` path under XDG_CONFIG_HOME or ~/.config."""
    xdg = os.getenv("XDG_CONFIG_HOME")
    if xdg is not None:
        cleaned = xdg.strip()
        if not cleaned or _has_control_or_surrogate(cleaned):
            raise ValueError("Invalid XDG_CONFIG_HOME value.")
        xdg_path = Path(cleaned)
        if not xdg_path.is_absolute():
            raise ValueError("XDG_CONFIG_HOME must be an absolute path.")
        return xdg_path / "ctfshitcli" / "profiles.json"
    return Path.home() / ".config" / "ctfshitcli" / "profiles.json"


def validate_profile_name(name: str, *, limits: Optional[ProfileLimits] = None) -> str:
    """Validate a local profile name."""
    active_limits = limits or ProfileLimits()
    if not isinstance(name, str):
        raise ValueError("Profile name must be a string.")
    if _has_control_or_surrogate(name):
        raise ValueError("Profile name must not contain control characters or invalid Unicode.")
    cleaned = name.strip()
    if not cleaned or cleaned in (".", ".."):
        raise ValueError("Profile name must not be empty, '.', or '..'.")
    if len(cleaned) > active_limits.max_name_len or not _PROFILE_NAME_RE.match(cleaned):
        raise ValueError(
            "Invalid profile name: use 1-64 characters [A-Za-z0-9._-] starting with an alphanumeric character."
        )
    return cleaned


def validate_profile_description(description: str, *, limits: Optional[ProfileLimits] = None) -> str:
    """Validate an optional non-secret profile description."""
    active_limits = limits or ProfileLimits()
    if not isinstance(description, str):
        raise ValueError("Profile description must be a string.")
    if _has_control_or_surrogate(description):
        raise ValueError("Profile description must not contain control characters or invalid Unicode.")
    cleaned = description.strip()
    if len(cleaned.encode("utf-8")) > active_limits.max_description_bytes:
        raise ValueError(
            f"Profile description exceeds limit ({active_limits.max_description_bytes} bytes)."
        )
    if redact_text(cleaned) != cleaned:
        raise ValueError("Profile description must not contain credential-like values.")
    return cleaned


def _check_owned_regular_or_dir(path: Path, *, expect_dir: bool, label: str) -> None:
    if not os.path.lexists(path):
        raise FileNotFoundError(f"{label} does not exist: {path}")
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink {label}: {path}")
    if expect_dir:
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Refusing non-directory {label}: {path}")
    else:
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular {label}: {path}")
        if st.st_nlink > 1:
            raise ValueError(f"Refusing hardlinked {label}: {path}")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise ValueError(f"Refusing unowned {label}: {path}")


def validate_profile_workspace_path(
    workspace_path: Path,
    *,
    limits: Optional[ProfileLimits] = None,
) -> Path:
    """Validate that `workspace_path` is a safe, absolute, owned directory containing `.ctf_config.json`."""
    active_limits = limits or ProfileLimits()
    raw_str = str(workspace_path)
    if not raw_str or _has_control_or_surrogate(raw_str):
        raise ValueError("Workspace path contains control characters or invalid Unicode.")
    if len(raw_str.encode("utf-8")) > active_limits.max_path_bytes:
        raise ValueError(f"Workspace path exceeds limit ({active_limits.max_path_bytes} bytes).")

    p = Path(workspace_path)
    if not p.is_absolute():
        raise ValueError(f"Workspace path must be absolute: {p}")
    if ".." in p.parts:
        raise ValueError(f"Workspace path must not contain '..' segments: {p}")

    _check_owned_regular_or_dir(p, expect_dir=True, label="workspace directory")
    resolved = p.resolve()
    _check_owned_regular_or_dir(resolved, expect_dir=True, label="workspace directory")

    cfg_path = resolved / WORKSPACE_CONFIG_FILENAME
    _check_owned_regular_or_dir(cfg_path, expect_dir=False, label=WORKSPACE_CONFIG_FILENAME)
    return resolved


def _ensure_safe_registry_path(registry_path: Path, *, create_parents: bool) -> Path:
    raw_str = str(registry_path)
    if not raw_str or _has_control_or_surrogate(raw_str):
        raise ValueError("Profile registry path contains control characters or invalid Unicode.")
    p = Path(registry_path)
    if not p.is_absolute() or ".." in p.parts:
        raise ValueError(f"Profile registry path must be a clean absolute path: {p}")

    parent = p.parent
    if create_parents:
        # Walk existing parents and create missing directories safely with 0o700.
        missing: List[Path] = []
        probe = parent
        while not os.path.lexists(probe):
            missing.append(probe)
            if probe.parent == probe:
                break
            probe = probe.parent
        if os.path.lexists(probe):
            _check_owned_regular_or_dir(probe, expect_dir=True, label="profile config directory")
        for d in reversed(missing):
            try:
                d.mkdir(mode=0o700)
                if os.name == "posix":
                    try:
                        os.chmod(d, 0o700)
                    except OSError:
                        pass
            except FileExistsError:
                pass
            _check_owned_regular_or_dir(d, expect_dir=True, label="profile config directory")
    elif os.path.lexists(parent):
        _check_owned_regular_or_dir(parent, expect_dir=True, label="profile config directory")

    if os.path.lexists(p):
        _check_owned_regular_or_dir(p, expect_dir=False, label="profile registry")
    return p


def _assert_no_forbidden_keys(obj: Dict[str, Any], context: str) -> None:
    for key in obj:
        if str(key).strip().lower() in _FORBIDDEN_PROFILE_KEYS:
            raise ValueError(f"Forbidden credential field '{key}' is not permitted in {context}.")


def _load_registry(
    registry_path: Path,
    *,
    limits: ProfileLimits,
) -> Tuple[Optional[str], Dict[str, LocalProfileEntry]]:
    if not os.path.lexists(registry_path):
        return None, {}

    _check_owned_regular_or_dir(registry_path, expect_dir=False, label="profile registry")
    raw = read_safe_json_file(registry_path, max_bytes=limits.max_file_bytes)
    if not isinstance(raw, dict):
        raise ValueError("Invalid profile registry: expected JSON object.")
    _assert_no_forbidden_keys(raw, "profile registry")

    version = raw.get("schema_version")
    if version != PROFILE_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported profile registry schema_version {version!r} (expected {PROFILE_SCHEMA_VERSION!r})."
        )

    raw_active = raw.get("active_profile")
    active_name: Optional[str] = None
    if raw_active is not None:
        active_name = validate_profile_name(str(raw_active), limits=limits)

    raw_profiles = raw.get("profiles", {})
    if not isinstance(raw_profiles, dict):
        raise ValueError("Invalid profile registry: 'profiles' must be a JSON object.")
    if len(raw_profiles) > limits.max_profiles:
        raise ValueError(f"Profile registry exceeds maximum profile count ({limits.max_profiles}).")

    entries: Dict[str, LocalProfileEntry] = {}
    for key_name, item in raw_profiles.items():
        canon_name = validate_profile_name(str(key_name), limits=limits)
        if not isinstance(item, dict):
            raise ValueError(f"Profile '{canon_name}' entry must be a JSON object.")
        _assert_no_forbidden_keys(item, f"profile '{canon_name}'")
        extra = set(item.keys()) - _ALLOWED_ENTRY_KEYS
        if extra:
            raise ValueError(f"Profile '{canon_name}' contains unsupported fields: {sorted(extra)}")
        ws_raw = item.get("workspace_path")
        if not isinstance(ws_raw, str) or not ws_raw.strip():
            raise ValueError(f"Profile '{canon_name}' is missing 'workspace_path'.")
        if _has_control_or_surrogate(ws_raw):
            raise ValueError(f"Profile '{canon_name}' has invalid workspace_path.")
        ws_path = Path(ws_raw)
        if not ws_path.is_absolute():
            raise ValueError(f"Profile '{canon_name}' workspace_path must be absolute.")
        raw_desc = item.get("description", "")
        if raw_desc is None:
            raw_desc = ""
        desc = validate_profile_description(raw_desc, limits=limits)
        default_flat = item.get("default_flat", False)
        if not isinstance(default_flat, bool):
            raise ValueError(f"Profile '{canon_name}' field 'default_flat' must be a boolean.")
        entries[canon_name] = LocalProfileEntry(
            name=canon_name,
            workspace_path=ws_path,
            description=desc,
            default_flat=default_flat,
            created_at=str(item.get("created_at") or ""),
            updated_at=str(item.get("updated_at") or ""),
        )

    if active_name is not None and active_name not in entries:
        active_name = None

    return active_name, entries


def _save_registry(
    registry_path: Path,
    *,
    active_profile: Optional[str],
    entries: Dict[str, LocalProfileEntry],
    limits: ProfileLimits,
) -> None:
    if len(entries) > limits.max_profiles:
        raise ValueError(f"Profile registry exceeds maximum profile count ({limits.max_profiles}).")
    payload: Dict[str, Any] = {
        "schema_version": PROFILE_SCHEMA_VERSION,
        "active_profile": active_profile,
        "profiles": {
            name: {
                "name": entry.name,
                "workspace_path": str(entry.workspace_path),
                "description": entry.description,
                "default_flat": bool(entry.default_flat),
                "created_at": entry.created_at,
                "updated_at": entry.updated_at,
            }
            for name, entry in sorted(entries.items())
        },
    }
    write_secure_json_file(
        registry_path,
        payload,
        mode=0o600,
        max_bytes=limits.max_file_bytes,
    )


def _inspect_entry(entry: LocalProfileEntry, *, active_name: Optional[str], limits: ProfileLimits) -> ProfileInspection:
    issues: List[str] = []
    ws_exists = os.path.lexists(entry.workspace_path)
    ws_valid = False
    cache_exists = False
    event_name: Optional[str] = None
    event_origin: Optional[str] = None

    try:
        resolved = validate_profile_workspace_path(entry.workspace_path, limits=limits)
        raw_cfg = read_safe_json_file(resolved / WORKSPACE_CONFIG_FILENAME, max_bytes=MAX_CONFIG_JSON_BYTES)
        if not isinstance(raw_cfg, dict):
            issues.append("Workspace .ctf_config.json is not a JSON object.")
        else:
            ws_valid = True
            raw_name = raw_cfg.get("ctf_name")
            if isinstance(raw_name, str) and raw_name.strip():
                event_name = redact_text(raw_name.strip())
            raw_url = raw_cfg.get("ctf_url")
            if isinstance(raw_url, str) and raw_url.strip():
                try:
                    origin = parse_http_origin(raw_url.strip(), allow_userinfo=True)
                    event_origin = f"{origin.scheme}://{origin.host}:{origin.port}"
                except ValueError:
                    issues.append("Workspace ctf_url is invalid.")
        cache_exists = os.path.lexists(resolved / "ctf_cache.db")
    except (FileNotFoundError, json.JSONDecodeError, ValueError, OSError) as exc:
        issues.append(redact_text(str(exc)))

    return ProfileInspection(
        entry=entry,
        is_active=(entry.name == active_name),
        workspace_exists=ws_exists,
        workspace_valid=ws_valid,
        cache_exists=cache_exists,
        event_name=event_name,
        event_origin=event_origin,
        issues=tuple(issues),
    )


def list_profiles(
    *,
    registry_path: Optional[Path] = None,
    limits: Optional[ProfileLimits] = None,
) -> ProfileListResult:
    """List all registered local profiles and inspect their workspace status read-only."""
    active_limits = limits or ProfileLimits()
    target = _ensure_safe_registry_path(
        registry_path if registry_path is not None else get_default_profiles_path(),
        create_parents=False,
    )
    active_name, entries = _load_registry(target, limits=active_limits)
    inspections = tuple(
        _inspect_entry(entries[name], active_name=active_name, limits=active_limits)
        for name in sorted(entries)
    )
    return ProfileListResult(
        registry_path=target,
        active_profile=active_name,
        profiles=inspections,
    )


def show_profile(
    name: Optional[str] = None,
    *,
    registry_path: Optional[Path] = None,
    limits: Optional[ProfileLimits] = None,
) -> ProfileInspection:
    """Inspect a named local profile (or the active profile when `name` is None)."""
    active_limits = limits or ProfileLimits()
    target = _ensure_safe_registry_path(
        registry_path if registry_path is not None else get_default_profiles_path(),
        create_parents=False,
    )
    active_name, entries = _load_registry(target, limits=active_limits)
    target_name = validate_profile_name(name, limits=active_limits) if name is not None else active_name
    if target_name is None:
        raise KeyError("No active profile is set and no profile name was provided.")
    entry = entries.get(target_name)
    if entry is None:
        raise KeyError(f"Profile '{target_name}' does not exist.")
    return _inspect_entry(entry, active_name=active_name, limits=active_limits)


def add_profile(
    name: str,
    workspace_path: Optional[Path] = None,
    *,
    description: str = "",
    default_flat: bool = False,
    force: bool = False,
    activate: bool = False,
    registry_path: Optional[Path] = None,
    limits: Optional[ProfileLimits] = None,
) -> ProfileOperationResult:
    """Register a validated local workspace under `name` without copying credentials."""
    active_limits = limits or ProfileLimits()
    canon_name = validate_profile_name(name, limits=active_limits)
    clean_desc = validate_profile_description(description, limits=active_limits)

    if workspace_path is None:
        detected = find_workspace_root()
        if detected is None:
            raise FileNotFoundError(
                "No CTF workspace found in current directory tree. Pass --workspace or run inside a workspace."
            )
        resolved_ws = validate_profile_workspace_path(detected, limits=active_limits)
    else:
        raw_ws = Path(workspace_path)
        if not raw_ws.is_absolute():
            raise ValueError(f"Workspace path must be absolute: {raw_ws}")
        resolved_ws = validate_profile_workspace_path(raw_ws, limits=active_limits)

    target = _ensure_safe_registry_path(
        registry_path if registry_path is not None else get_default_profiles_path(),
        create_parents=True,
    )

    now_iso = datetime.now(timezone.utc).isoformat()
    with directory_write_lock(target.parent):
        active_name, entries = _load_registry(target, limits=active_limits)
        existed = canon_name in entries
        if existed and not force:
            raise FileExistsError(
                f"Profile '{canon_name}' already exists; pass --force to update it."
            )
        if not existed and len(entries) >= active_limits.max_profiles:
            raise ValueError(f"Cannot add profile: maximum limit ({active_limits.max_profiles}) reached.")

        created_at = entries[canon_name].created_at if existed and entries[canon_name].created_at else now_iso
        entries[canon_name] = LocalProfileEntry(
            name=canon_name,
            workspace_path=resolved_ws,
            description=clean_desc,
            default_flat=bool(default_flat),
            created_at=created_at,
            updated_at=now_iso,
        )
        new_active = canon_name if activate else active_name
        _save_registry(target, active_profile=new_active, entries=entries, limits=active_limits)

    return ProfileOperationResult(
        action="updated" if existed else "added",
        profile_name=canon_name,
        workspace_path=resolved_ws,
        active_profile=new_active,
    )


def use_profile(
    name: str,
    *,
    registry_path: Optional[Path] = None,
    limits: Optional[ProfileLimits] = None,
) -> ProfileOperationResult:
    """Mark an existing valid local profile as the active local profile."""
    active_limits = limits or ProfileLimits()
    canon_name = validate_profile_name(name, limits=active_limits)
    target = _ensure_safe_registry_path(
        registry_path if registry_path is not None else get_default_profiles_path(),
        create_parents=False,
    )
    if not os.path.lexists(target):
        raise KeyError(f"Profile '{canon_name}' does not exist.")
    with directory_write_lock(target.parent):
        _, entries = _load_registry(target, limits=active_limits)
        entry = entries.get(canon_name)
        if entry is None:
            raise KeyError(f"Profile '{canon_name}' does not exist.")
        resolved_ws = validate_profile_workspace_path(entry.workspace_path, limits=active_limits)
        _save_registry(target, active_profile=canon_name, entries=entries, limits=active_limits)

    return ProfileOperationResult(
        action="activated",
        profile_name=canon_name,
        workspace_path=resolved_ws,
        active_profile=canon_name,
    )


def remove_profile(
    name: str,
    *,
    registry_path: Optional[Path] = None,
    limits: Optional[ProfileLimits] = None,
) -> ProfileOperationResult:
    """Remove a profile entry from the registry without deleting any workspace files."""
    active_limits = limits or ProfileLimits()
    canon_name = validate_profile_name(name, limits=active_limits)
    target = _ensure_safe_registry_path(
        registry_path if registry_path is not None else get_default_profiles_path(),
        create_parents=False,
    )
    if not os.path.lexists(target):
        raise KeyError(f"Profile '{canon_name}' does not exist.")
    with directory_write_lock(target.parent):
        active_name, entries = _load_registry(target, limits=active_limits)
        entry = entries.pop(canon_name, None)
        if entry is None:
            raise KeyError(f"Profile '{canon_name}' does not exist.")
        new_active = None if active_name == canon_name else active_name
        _save_registry(target, active_profile=new_active, entries=entries, limits=active_limits)

    return ProfileOperationResult(
        action="removed",
        profile_name=canon_name,
        workspace_path=entry.workspace_path,
        active_profile=new_active,
    )


def resolve_profile_entry(
    name: str,
    *,
    registry_path: Optional[Path] = None,
    limits: Optional[ProfileLimits] = None,
) -> Tuple[Path, LocalProfileEntry]:
    """Resolve and validate the workspace directory and entry metadata for a registered local profile."""
    active_limits = limits or ProfileLimits()
    canon_name = validate_profile_name(name, limits=active_limits)
    target = _ensure_safe_registry_path(
        registry_path if registry_path is not None else get_default_profiles_path(),
        create_parents=False,
    )
    _, entries = _load_registry(target, limits=active_limits)
    entry = entries.get(canon_name)
    if entry is None:
        raise KeyError(f"Profile '{canon_name}' does not exist.")
    resolved_ws = validate_profile_workspace_path(entry.workspace_path, limits=active_limits)
    return resolved_ws, entry


def resolve_profile_workspace(
    name: str,
    *,
    registry_path: Optional[Path] = None,
    limits: Optional[ProfileLimits] = None,
) -> Path:
    """Resolve and validate the workspace directory for a registered local profile."""
    resolved_ws, _ = resolve_profile_entry(name, registry_path=registry_path, limits=limits)
    return resolved_ws
