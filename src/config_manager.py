"""
Configuration Manager Module
Handles loading, validation, and management of CTFd API credentials and settings.

v2.0 Changes:
  - Added JSON workspace config (.ctf_config.json) support alongside .env
  - Added resolve_config() — tries workspace config → env file (priority cascade)
  - Relaxed HTTPS-only enforcement: http:// allowed for local CTFd instances
  - Pydantic v2 compatible (removed deprecated @validator, uses @field_validator)

v3.0 Changes:
  - Added discord_webhook_url (Optional[str]) — for Discord notification support
"""

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from dotenv import dotenv_values, load_dotenv
from pydantic import BaseModel, Field, field_validator

from src.security import (
    parse_http_origin,
    read_safe_json_file,
    redact_text,
    sanitize_url,
    validate_discord_webhook_url,
)

logger = logging.getLogger(__name__)

# ─── Pydantic Config Model ────────────────────────────────────────────────────

class CTFdConfig(BaseModel):
    """
    Pydantic model for validating CTFd configuration.
    Ensures type safety and runtime validation of all config values.
    """

    ctf_url: str = Field(
        ...,
        description="CTFd platform URL (http or https)",
        examples=["https://ctf.example.com", "http://localhost:8000"],
    )
    ctf_token: str = Field(
        ...,
        min_length=1,
        description="API token from CTFd platform",
        repr=False,
    )
    poll_interval: int = Field(
        default=30,
        ge=5,
        le=3600,
        description="Scoreboard polling interval in seconds (5-3600)",
    )
    api_timeout: int = Field(
        default=15,
        ge=1,
        le=120,
        description="API request timeout in seconds (1-120)",
    )
    max_retries: int = Field(
        default=3,
        ge=0,
        le=10,
        description="Maximum API retry attempts (0-10)",
    )
    log_level: str = Field(
        default="INFO",
        description="Logging level (DEBUG, INFO, WARNING, ERROR)",
    )
    ctf_name: str = Field(
        default="",
        description="Human-readable CTF event name",
    )
    discord_webhook_url: Optional[str] = Field(
        default=None,
        description="Discord webhook URL for flag-solved notifications (optional)",
        repr=False,
    )
    llm_api_key: str = Field(
        default="",
        description="API key for LLM-based autonomous analysis",
        repr=False,
    )
    flag_format: str = Field(
        default="",
        description="Optional flag format (e.g. FlagTryna{})",
    )

    @field_validator("discord_webhook_url", mode="before")
    @classmethod
    def validate_discord_webhook(cls, v: Optional[str]) -> Optional[str]:
        """Normalize Discord webhook URL; accept None to disable notifications."""
        if v is None or str(v).strip() == "":
            return None
        return validate_discord_webhook_url(str(v))

    @field_validator("ctf_url", mode="before")
    @classmethod
    def validate_ctf_url(cls, v: str) -> str:
        """Normalize CTFd URL to scheme://host — strip any path, query, or fragment.

        CTFd's API is always at <base>/api/v1/..., so passing a URL that
        includes a path like https://demo.ctfd.io/challenges would break
        every API call.  We detect and strip the path automatically.
        """
        if not v:
            raise ValueError("CTF URL must not be empty")

        v = str(v).strip().rstrip("/")

        if not (v.startswith("https://") or v.startswith("http://")):
            raise ValueError(
                f"CTF URL must start with http:// or https://, got: {sanitize_url(v)!r}"
            )

        parsed = urlparse(v)

        # Warn and strip if user supplied a path (e.g. /challenges, /login, etc.)
        if parsed.path and parsed.path != "/":
            clean = f"{parsed.scheme}://{parsed.netloc}"
            logger.warning(
                f"CTF URL path stripped: {sanitize_url(v)!r} → {sanitize_url(clean)!r}. "
                "The base URL must not include a path; /api/v1/* is appended automatically."
            )
            return clean

        return f"{parsed.scheme}://{parsed.netloc}"

    @field_validator("ctf_token", mode="before")
    @classmethod
    def validate_ctf_token(cls, v: str) -> str:
        """Ensure API token is provided and non-empty."""
        if not v or not str(v).strip():
            raise ValueError("CTF token must not be empty")
        return str(v).strip()

    @field_validator("log_level", mode="before")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Ensure log level is valid."""
        valid = {"DEBUG", "INFO", "WARNING", "ERROR"}
        upper = str(v).upper()
        if upper not in valid:
            raise ValueError(f"LOG_LEVEL must be one of {valid}, got {v!r}")
        return upper

    model_config = {"arbitrary_types_allowed": True, "hide_input_in_errors": True}

    def __repr_args__(self):
        for name, value in super().__repr_args__():
            if name == "ctf_url" and isinstance(value, str):
                yield name, sanitize_url(value)
            else:
                yield name, value


# ─── Config Manager ───────────────────────────────────────────────────────────

class ConfigManager:
    """
    Configuration Manager for CTFd Swiss Army Knife Client.

    Supports two config sources:
      1. .ctf_config.json  — workspace-local JSON config (created by 'ctf init')
      2. .env              — legacy environment file (backward compatible)

    Use resolve_config() to auto-select the appropriate source.
    """

    def __init__(self, config: CTFdConfig):
        """
        Initialize with a pre-validated CTFdConfig instance.

        Args:
            config: Validated CTFdConfig model.
        """
        self.config = config

    # ── Properties ────────────────────────────────────────────────────────────

    @property
    def ctf_url(self) -> str:
        """CTFd platform URL."""
        return self.config.ctf_url

    @property
    def api_token(self) -> str:
        """CTFd API token."""
        return self.config.ctf_token

    @property
    def ctf_name(self) -> str:
        """CTF event name."""
        return self.config.ctf_name

    @property
    def poll_interval(self) -> int:
        """Scoreboard polling interval (seconds)."""
        return self.config.poll_interval

    @property
    def api_timeout(self) -> int:
        """API request timeout (seconds)."""
        return self.config.api_timeout

    @property
    def max_retries(self) -> int:
        """Maximum retry attempts for failed requests."""
        return self.config.max_retries

    @property
    def log_level(self) -> str:
        """Logging level string."""
        return self.config.log_level

    @property
    def discord_webhook_url(self) -> Optional[str]:
        """Discord webhook URL for flag-solved notifications (None if not set)."""
        return self.config.discord_webhook_url
        
    @property
    def llm_api_key(self) -> str:
        """API key for LLM analysis."""
        return self.config.llm_api_key

    @property
    def flag_format(self) -> str:
        """Flag format for submissions and watching."""
        return self.config.flag_format

    @property
    def authorization_header(self) -> dict:
        """Authorization header dict for API requests."""
        return {
            "Authorization": f"Token {self.api_token}",
            "Content-Type":  "application/json",
        }

    # ── Display ───────────────────────────────────────────────────────────────

    def display_config(self) -> None:
        """
        Display current configuration (token masked for security).
        Calls into ui_renderer to keep concerns separate.
        """
        from src.ui_renderer import render_config_panel
        render_config_panel(self)


# ─── Loaders ─────────────────────────────────────────────────────────────────

def load_from_env(env_path: Optional[Path] = None) -> ConfigManager:
    """
    Load configuration from a .env file.

    Args:
        env_path: Path to .env file. Defaults to .env in current directory.

    Returns:
        Initialized ConfigManager instance.

    Raises:
        FileNotFoundError: If .env file not found.
        ValueError:        If configuration validation fails.
    """
    env_path = Path(env_path or ".env")

    if not env_path.exists():
        raise FileNotFoundError(
            f".env file not found at {env_path.resolve()}.\n"
            "Copy .env.example to .env and fill in your CTFd credentials."
        )

    load_dotenv(env_path, override=True)

    try:
        config = CTFdConfig(
            ctf_url=os.getenv("CTF_URL", ""),
            ctf_token=os.getenv("CTF_TOKEN", ""),
            poll_interval=int(os.getenv("POLL_INTERVAL", 30)),
            api_timeout=int(os.getenv("API_TIMEOUT", 15)),
            max_retries=int(os.getenv("MAX_RETRIES", 3)),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            discord_webhook_url=os.getenv("DISCORD_WEBHOOK_URL") or None,
            llm_api_key=os.getenv("LLM_API_KEY", ""),
            flag_format=os.getenv("FLAG_FORMAT", ""),
        )
    except (ValueError, TypeError) as e:
        raise ValueError(
            f"Configuration validation failed: {redact_text(str(e))}\n"
            "Please check your .env file."
        ) from e

    logger.debug(f"Loaded config from .env: {env_path}")
    return ConfigManager(config)


class WorkspaceConfigError(ValueError):
    """Raised when a workspace .ctf_config.json integer/setting is invalid and must not silently fall back."""


def _parse_config_int(
    raw: Dict[str, Any],
    field_name: str,
    default: int,
    *,
    min_value: int,
    max_value: int,
) -> int:
    """Parse and range-check an integer config value, rejecting bool/float/null."""
    if field_name not in raw:
        return default
    raw_val = raw[field_name]
    if raw_val is False and field_name == "max_retries":
        logger.warning(
            "Workspace config '%s' uses legacy boolean value False; treating as 0 retries. "
            "Update .ctf_config.json to use an integer (0-10).",
            field_name,
        )
        return 0
    if raw_val is None or isinstance(raw_val, (bool, float)):
        raise WorkspaceConfigError(
            f"Invalid workspace setting '{field_name}': expected integer, got {raw_val!r}"
        )
    try:
        val = int(raw_val)
    except (ValueError, TypeError) as e:
        raise WorkspaceConfigError(
            f"Invalid workspace setting '{field_name}': expected integer"
        ) from e
    if val < min_value or val > max_value:
        raise WorkspaceConfigError(
            f"Invalid workspace setting '{field_name}': expected integer between {min_value} and {max_value}, got {val}"
        )
    return val


def load_from_workspace(config_path: Path) -> ConfigManager:
    """
    Load configuration from a .ctf_config.json workspace file.

    Args:
        config_path: Path to .ctf_config.json.

    Returns:
        Initialized ConfigManager instance.

    Raises:
        FileNotFoundError: If config file not found.
        ValueError:        If JSON is malformed or validation fails.
    """
    config_path = Path(config_path)
    if not os.path.lexists(config_path):
        raise FileNotFoundError(
            f"Workspace config not found: {config_path}"
        )

    try:
        raw = read_safe_json_file(config_path, max_bytes=1 * 1024 * 1024)
    except json.JSONDecodeError as e:
        raise ValueError(f"Malformed .ctf_config.json: {e}") from e
    if not isinstance(raw, dict):
        raise ValueError("Invalid .ctf_config.json: expected JSON object.")

    try:
        config = CTFdConfig(
            ctf_url=raw.get("ctf_url", ""),
            ctf_token=raw.get("ctf_token", ""),
            ctf_name=raw.get("ctf_name", ""),
            poll_interval=_parse_config_int(raw, "poll_interval", 30, min_value=5, max_value=3600),
            api_timeout=_parse_config_int(raw, "api_timeout", 15, min_value=1, max_value=120),
            max_retries=_parse_config_int(raw, "max_retries", 3, min_value=0, max_value=10),
            log_level=raw.get("log_level", "INFO"),
            discord_webhook_url=raw.get("discord_webhook_url") or None,
            llm_api_key=raw.get("llm_api_key", ""),
            flag_format=raw.get("flag_format", ""),
        )
    except WorkspaceConfigError as e:
        raise WorkspaceConfigError(
            f"Invalid workspace config ({config_path}): {redact_text(str(e))}. "
            "Fix the workspace setting or pass --env to select an explicit .env file."
        ) from e
    except (ValueError, TypeError) as e:
        raise ValueError(
            f"Workspace config validation failed: {redact_text(str(e))}\n"
            f"Check {config_path}"
        ) from e

    logger.debug(f"Loaded config from workspace: {config_path}")
    return ConfigManager(config)


def resolve_config(env_path: Optional[Path] = None) -> ConfigManager:
    """
    Resolve configuration using the priority cascade:
      1. .ctf_config.json  — auto-detected by walking up the directory tree
      2. .env              — explicit path or default .env in cwd

    Args:
        env_path: Explicit path to .env file (optional, used as fallback).

    Returns:
        Initialized ConfigManager instance.

    Raises:
        FileNotFoundError: If neither config source is found.
        ValueError:        If configuration validation fails.
    """
    from src.workspace_manager import find_workspace_root, WORKSPACE_CONFIG_FILENAME

    # Try workspace config first
    workspace_root = find_workspace_root()
    if workspace_root is not None:
        workspace_config = workspace_root / WORKSPACE_CONFIG_FILENAME
        try:
            mgr = load_from_workspace(workspace_config)
            logger.info(f"Using workspace config: {workspace_config}")
            return mgr
        except WorkspaceConfigError:
            raise
        except (FileNotFoundError, ValueError) as e:
            logger.warning(f"Workspace config invalid, falling back to .env: {redact_text(str(e))}")

    # Fall back to .env
    return load_from_env(env_path)


def resolve_event_url(
    env_path: Optional[Path] = None,
    workspace_root: Optional[Path] = None,
) -> Optional[str]:
    """
    Resolve the non-secret CTFd event URL using the same source precedence as
    `resolve_config()` without requiring `ctf_token` or mutating `os.environ`.

    Malformed URL candidates are rejected before selection; if a higher-precedence
    candidate is malformed, fallback candidates are still checked, and if no usable
    candidate exists a `ValueError` is raised rather than returning `None`.
    """
    first_error: Optional[str] = None

    def _validate_candidate(raw_val: Any, source_label: str) -> Optional[str]:
        nonlocal first_error
        if raw_val is None:
            return None
        if not isinstance(raw_val, str):
            if first_error is None:
                first_error = f"Invalid CTFd URL in {source_label}: expected string."
            return None
        cleaned = raw_val.strip().rstrip("/")
        if not cleaned:
            return None
        try:
            parse_http_origin(cleaned)
        except ValueError as exc:
            if first_error is None:
                first_error = f"Invalid CTFd URL in {source_label}: {exc}"
            return None
        return cleaned

    if env_path is not None:
        ep = Path(env_path)
        if ep.is_file():
            vals = dotenv_values(ep)
            valid = _validate_candidate(vals.get("CTF_URL"), str(ep))
            if valid is not None:
                return valid
            if first_error is not None:
                raise ValueError(first_error)
        valid = _validate_candidate(os.getenv("CTF_URL"), "CTF_URL")
        if valid is not None:
            return valid
        if first_error is not None:
            raise ValueError(first_error)
        return None

    from src.workspace_manager import WORKSPACE_CONFIG_FILENAME, find_workspace_root

    root = workspace_root or find_workspace_root()
    if root is not None:
        ws_cfg = Path(root) / WORKSPACE_CONFIG_FILENAME
        if os.path.lexists(ws_cfg):
            try:
                raw = read_safe_json_file(ws_cfg, max_bytes=1 * 1024 * 1024)
            except (json.JSONDecodeError, OSError, ValueError) as exc:
                if first_error is None:
                    first_error = f"Invalid {WORKSPACE_CONFIG_FILENAME}: {redact_text(str(exc))}"
                raw = None
            if isinstance(raw, dict):
                valid = _validate_candidate(raw.get("ctf_url"), WORKSPACE_CONFIG_FILENAME)
                if valid is not None:
                    return valid
            elif raw is not None and first_error is None:
                first_error = f"Invalid {WORKSPACE_CONFIG_FILENAME}: expected JSON object."

    default_env = Path(".env")
    if default_env.is_file():
        vals = dotenv_values(default_env)
        valid = _validate_candidate(vals.get("CTF_URL"), ".env")
        if valid is not None:
            return valid

    valid = _validate_candidate(os.getenv("CTF_URL"), "CTF_URL")
    if valid is not None:
        return valid

    if first_error is not None:
        raise ValueError(first_error)
    return None


# ── Backward-compat alias ─────────────────────────────────────────────────────

def load_config(env_path: Optional[Path] = None) -> ConfigManager:
    """
    Legacy convenience function — loads from .env.
    New code should prefer resolve_config().
    """
    return load_from_env(env_path)
