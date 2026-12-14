"""Workspace configuration update application service."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ctfshitcli.models import ConfigUpdateResult
from ctfshitcli.offline_cache import canonical_event_origin, inspect_cache
from ctfshitcli.security import is_sensitive_config_key, redact_value, sanitize_url
from ctfshitcli.workspace_manager import find_workspace_root, update_workspace_config


def update_workspace_setting(
    key: str,
    value: str,
    *,
    workspace_root: Optional[Path] = None,
) -> ConfigUpdateResult:
    """Update a workspace configuration setting and check for offline cache identity mismatch."""
    resolved_root = workspace_root if workspace_root is not None else find_workspace_root()
    canonical, written = update_workspace_config(key, value, workspace_root=resolved_root)
    sensitive = is_sensitive_config_key(canonical)
    if sensitive:
        safe_display = redact_value(written, empty_placeholder="<empty>")
    elif canonical == "ctf_url":
        safe_display = sanitize_url(str(written))
    else:
        safe_display = str(written)

    cache_mismatch = False
    warnings = []
    if canonical == "ctf_url" and resolved_root is not None:
        try:
            new_origin = canonical_event_origin(str(written))
            insp = inspect_cache(resolved_root, expected_origin=new_origin)
            if insp.status == "identity_mismatch":
                cache_mismatch = True
                warnings.append(
                    "Existing ctf_cache.db belongs to a different event origin and will not be reused for this URL. "
                    "Back up or remove ctf_cache.db (and any -wal/-shm sidecars) before running 'ctf sync --offline' for the new event."
                )
        except (ValueError, OSError) as exc:
            warnings.append(f"Could not inspect offline cache after updating ctf_url: {exc}")

    return ConfigUpdateResult(
        canonical_key=canonical,
        written_value=written,
        safe_display_value=safe_display,
        is_sensitive=sensitive,
        cache_identity_mismatch=cache_mismatch,
        warnings=tuple(warnings),
    )
