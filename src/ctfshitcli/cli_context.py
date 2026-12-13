"""Shared CLI context helpers for configuration resolution, API client creation, and workspace slugs."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Mapping, Optional

from ctfshitcli.api_client import CTFdAPIClient
from ctfshitcli.config_manager import ConfigManager, load_from_env, resolve_config, resolve_event_url
from ctfshitcli.offline_cache import canonical_event_origin
from ctfshitcli.ui_renderer import render_error


def slugify(text: str) -> str:
    """Convert text to a filesystem-safe, URL-friendly slug.

    Examples:
        "PicoCTF 2025"  -> "picoctf-2025"
        "SQL Injection!" -> "sql-injection"
        "Web/XSS"        -> "web-xss"
    """
    text = str(text).lower().strip()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"[\s_/\\]+", "-", text)
    text = re.sub(r"-+", "-", text)
    text = text.strip("-")
    return text or "challenge"


def load_config(ctx_obj: Optional[Mapping[str, Any]]) -> ConfigManager:
    """Resolve configuration from `--env` path or workspace/environment defaults."""
    env_path = (ctx_obj or {}).get("env")
    try:
        return load_from_env(env_path) if env_path else resolve_config()
    except FileNotFoundError as exc:
        render_error("Configuration Not Found", str(exc))
        sys.exit(1)
    except ValueError as exc:
        render_error("Configuration Invalid", str(exc))
        sys.exit(1)


def make_client(config: ConfigManager) -> CTFdAPIClient:
    """Construct a configured CTFd API client from a resolved ConfigManager."""
    return CTFdAPIClient(
        base_url=config.ctf_url,
        api_token=config.api_token,
        timeout=config.api_timeout,
        max_retries=config.max_retries,
    )


def resolve_offline_expected_origin(
    ctx_obj: Optional[Mapping[str, Any]],
    workspace_root: Path,
) -> Optional[str]:
    """Read non-secret event origin using the same URL source precedence as online/sync commands."""
    raw_url = resolve_event_url(env_path=(ctx_obj or {}).get("env"), workspace_root=workspace_root)
    if not raw_url:
        return None
    return canonical_event_origin(raw_url)
