"""Shared CLI context helpers for configuration resolution, API client creation, and workspace slugs."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping, Optional

from ctfshitcli.ui_renderer import render_error
from ctfshitcli.workspace_manager import slugify as slugify

if TYPE_CHECKING:
    from ctfshitcli.api_client import CTFdAPIClient
    from ctfshitcli.config_manager import ConfigManager


def load_config(ctx_obj: Optional[Mapping[str, Any]]) -> ConfigManager:
    """Resolve configuration from `--env` path or workspace/environment defaults."""
    from ctfshitcli.config_manager import load_from_env, resolve_config

    from ctfshitcli.i18n import t
    from ctfshitcli.security import redact_text

    env_path = (ctx_obj or {}).get("env")
    try:
        return load_from_env(env_path) if env_path else resolve_config()
    except FileNotFoundError as exc:
        render_error(t("config.not_found_title"), redact_text(str(exc)))
        sys.exit(1)
    except ValueError as exc:
        render_error(t("config.invalid_title"), redact_text(str(exc)))
        sys.exit(1)


def make_client(config: ConfigManager) -> CTFdAPIClient:
    """Construct a configured CTFd API client from a resolved ConfigManager."""
    from ctfshitcli.api_client import CTFdAPIClient

    return CTFdAPIClient(
        base_url=config.ctf_url,
        api_token=config.api_token,
        timeout=config.api_timeout,
        max_retries=config.max_retries,
    )


def resolve_offline_expected_origin(
    ctx_obj: Optional[Mapping[str, Any]],
    workspace_root: Path,
    *,
    cwd: Optional[Path] = None,
) -> Optional[str]:
    """Read non-secret event origin using the same URL source precedence as online/sync commands."""
    from ctfshitcli.config_manager import resolve_event_url
    from ctfshitcli.offline_cache import canonical_event_origin

    raw_url = resolve_event_url(
        env_path=(ctx_obj or {}).get("env"),
        workspace_root=workspace_root,
        cwd=cwd,
    )
    if not raw_url:
        return None
    return canonical_event_origin(raw_url)
