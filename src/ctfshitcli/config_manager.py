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
  - Unified authoritative source-selection & event-identity contract (T3.7)
"""

from __future__ import annotations

import errno
import io
import json
import logging
import os
import stat
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from dotenv import dotenv_values
from pydantic import BaseModel, Field, field_validator

from ctfshitcli.exceptions import WorkspaceConfigError as WorkspaceConfigError
from ctfshitcli.security import (
    parse_http_origin,
    read_safe_json_file,
    redact_text,
    sanitize_url,
    validate_discord_webhook_url,
)

logger = logging.getLogger(__name__)

MAX_ENV_FILE_BYTES = 1 * 1024 * 1024
MAX_WORKSPACE_CONFIG_BYTES = 1 * 1024 * 1024
_VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR"})


# WorkspaceConfigError is re-exported from ctfshitcli.exceptions


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def validate_ctf_url_value(raw: Any) -> str:
    """Validate and normalize a CTFd platform base URL (`http://` or `https://`)."""
    if not isinstance(raw, str):
        raise ValueError("CTF URL must be a string")
    v = raw.strip().rstrip("/")
    if not v:
        raise ValueError("CTF URL must not be empty")
    if _has_control_chars(v) or any(ch.isspace() for ch in v):
        raise ValueError(f"CTF URL contains whitespace or control characters: {sanitize_url(v)!r}")
    if not (v.startswith("https://") or v.startswith("http://")):
        raise ValueError(
            f"CTF URL must start with http:// or https://, got: {sanitize_url(v)!r}"
        )

    try:
        parse_http_origin(v, allow_userinfo=True)
    except ValueError as exc:
        raise ValueError(f"Invalid CTF URL {sanitize_url(v)!r}: {exc}") from exc

    parsed = urlparse(v)
    if parsed.path and parsed.path != "/":
        clean = f"{parsed.scheme}://{parsed.netloc}"
        logger.warning(
            "CTF URL path stripped: %r -> %r. The base URL must not include a path; /api/v1/* is appended automatically.",
            sanitize_url(v),
            sanitize_url(clean),
        )
        return clean
    return f"{parsed.scheme}://{parsed.netloc}"


def validate_ctf_token_value(raw: Any) -> str:
    """Validate that an API token is a non-empty string without control characters."""
    if not isinstance(raw, str):
        raise ValueError("CTF token must be a non-empty string")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("CTF token must not be empty")
    if _has_control_chars(cleaned):
        raise ValueError("CTF token must not contain control characters")
    return cleaned


def validate_ctf_name_value(raw: Any) -> str:
    """Validate optional human-readable CTF event name."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError(f"CTF name must be a string, got {type(raw).__name__}")
    return raw.strip()


def validate_log_level_value(raw: Any) -> str:
    """Validate log level string."""
    if not isinstance(raw, str):
        raise ValueError(f"LOG_LEVEL must be one of {sorted(_VALID_LOG_LEVELS)}")
    upper = raw.strip().upper()
    if upper not in _VALID_LOG_LEVELS:
        raise ValueError(f"LOG_LEVEL must be one of {sorted(_VALID_LOG_LEVELS)}, got {raw!r}")
    return upper


def validate_flag_format_value(raw: Any) -> str:
    """Validate optional flag format template (empty or `<prefix>{}`)."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError(f"flag_format must be a string, got {type(raw).__name__}")
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if _has_control_chars(cleaned):
        raise ValueError("flag_format must not contain control characters")
    if "{}" not in cleaned:
        raise ValueError(f"Invalid flag_format {cleaned!r}: expected '{{}}' placeholder (e.g. 'CTF{{}}')")
    prefix = cleaned.split("{", 1)[0]
    if not prefix:
        raise ValueError(f"Invalid flag_format {cleaned!r}: prefix before '{{' must not be empty")
    return cleaned


def validate_llm_api_key_value(raw: Any) -> str:
    """Validate optional LLM API key without disclosing its value in errors."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError("llm_api_key must be a string (value redacted)")
    cleaned = raw.strip()
    if _has_control_chars(cleaned):
        raise ValueError("llm_api_key must not contain control characters (value redacted)")
    return cleaned


def validate_discord_webhook_value(raw: Any) -> Optional[str]:
    """Validate optional Discord webhook URL (`None` or blank disables notifications)."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError("discord_webhook_url must be a valid HTTPS Discord webhook URL (value redacted)")
    if raw.strip() == "":
        return None
    return validate_discord_webhook_url(raw)


def validate_discord_include_flag_value(raw: Any) -> bool:
    """Validate boolean `discord_include_flag` setting across JSON and env strings."""
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        lowered = raw.strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off"):
            return False
    raise ValueError(f"discord_include_flag must be a boolean (true/false), got {raw!r}")


def validate_config_int_value(
    raw: Any,
    field_name: str,
    *,
    min_value: int,
    max_value: int,
    allow_legacy_false: bool = False,
) -> int:
    """Validate and range-check a config integer, rejecting bool/float/null/non-numeric strings."""
    if raw is False and allow_legacy_false and field_name == "max_retries":
        logger.warning(
            "Workspace config '%s' uses legacy boolean value False; treating as 0 retries. "
            "Update .ctf_config.json to use an integer (0-10).",
            field_name,
        )
        return 0
    if raw is None or isinstance(raw, (bool, float)):
        raise ValueError(f"Invalid setting '{field_name}': expected integer, got {raw!r}")
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped or not (stripped.lstrip("+-").isdigit()):
            raise ValueError(f"Invalid setting '{field_name}': expected integer, got {raw!r}")
        val = int(stripped)
    elif isinstance(raw, int):
        val = raw
    else:
        raise ValueError(f"Invalid setting '{field_name}': expected integer, got {raw!r}")
    if val < min_value or val > max_value:
        raise ValueError(
            f"Invalid setting '{field_name}': expected integer between {min_value} and {max_value}, got {val}"
        )
    return val


def _parse_env_int(
    raw_val: Optional[str],
    field_name: str,
    default: int,
    *,
    min_value: int,
    max_value: int,
) -> int:
    if raw_val is None:
        return default
    return validate_config_int_value(
        raw_val,
        field_name,
        min_value=min_value,
        max_value=max_value,
        allow_legacy_false=False,
    )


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
    try:
        return validate_config_int_value(
            raw[field_name],
            field_name,
            min_value=min_value,
            max_value=max_value,
            allow_legacy_false=True,
        )
    except ValueError as exc:
        raise WorkspaceConfigError(str(exc)) from exc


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
    discord_include_flag: bool = Field(
        default=True,
        description="Whether Discord solve notifications include the submitted flag spoiler.",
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
    def validate_discord_webhook(cls, v: Any) -> Optional[str]:
        """Normalize Discord webhook URL; accept None to disable notifications."""
        return validate_discord_webhook_value(v)

    @field_validator("discord_include_flag", mode="before")
    @classmethod
    def validate_discord_include_flag(cls, v: Any) -> bool:
        if v is None:
            return True
        return validate_discord_include_flag_value(v)

    @field_validator("ctf_url", mode="before")
    @classmethod
    def validate_ctf_url(cls, v: Any) -> str:
        """Normalize CTFd URL to scheme://host — strip any path, query, or fragment."""
        return validate_ctf_url_value(v)

    @field_validator("ctf_token", mode="before")
    @classmethod
    def validate_ctf_token(cls, v: Any) -> str:
        """Ensure API token is provided and non-empty."""
        return validate_ctf_token_value(v)

    @field_validator("log_level", mode="before")
    @classmethod
    def validate_log_level(cls, v: Any) -> str:
        """Ensure log level is valid."""
        return validate_log_level_value(v)

    @field_validator("ctf_name", mode="before")
    @classmethod
    def validate_ctf_name(cls, v: Any) -> str:
        return validate_ctf_name_value(v)

    @field_validator("llm_api_key", mode="before")
    @classmethod
    def validate_llm_api_key(cls, v: Any) -> str:
        return validate_llm_api_key_value(v)

    @field_validator("flag_format", mode="before")
    @classmethod
    def validate_flag_format(cls, v: Any) -> str:
        return validate_flag_format_value(v)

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
        self.config = config

    # ── Properties ────────────────────────────────────────────────────────────

    @property
    def ctf_url(self) -> str:
        return self.config.ctf_url

    @property
    def api_token(self) -> str:
        return self.config.ctf_token

    @property
    def ctf_name(self) -> str:
        return self.config.ctf_name

    @property
    def poll_interval(self) -> int:
        return self.config.poll_interval

    @property
    def api_timeout(self) -> int:
        return self.config.api_timeout

    @property
    def max_retries(self) -> int:
        return self.config.max_retries

    @property
    def log_level(self) -> str:
        return self.config.log_level

    @property
    def discord_webhook_url(self) -> Optional[str]:
        return self.config.discord_webhook_url

    @property
    def discord_include_flag(self) -> bool:
        return self.config.discord_include_flag

    @property
    def llm_api_key(self) -> str:
        return self.config.llm_api_key

    @property
    def flag_format(self) -> str:
        return self.config.flag_format

    @property
    def authorization_header(self) -> dict:
        return {
            "Authorization": f"Token {self.api_token}",
            "Content-Type": "application/json",
        }

    # ── Display ───────────────────────────────────────────────────────────────

    def display_config(self) -> None:
        from ctfshitcli.ui_renderer import render_config_panel
        render_config_panel(self)


# ─── Bounded .env Reader ──────────────────────────────────────────────────────

def _read_bounded_env_file(env_path: Path) -> Dict[str, Optional[str]]:
    """Safely read and parse a regular `.env` file within `MAX_ENV_FILE_BYTES` without mutating `os.environ`."""
    if not os.path.lexists(env_path):
        raise FileNotFoundError(
            f".env file not found at {env_path.resolve()}.\n"
            "Copy .env.example to .env and fill in your CTFd credentials."
        )

    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(env_path, os.O_RDONLY | o_nonblock)
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f".env file not found at {env_path.resolve()}.\n"
            "Copy .env.example to .env and fill in your CTFd credentials."
        ) from exc
    except OSError as exc:
        if exc.errno in (errno.EISDIR, errno.ENXIO):
            raise ValueError(f"Refusing non-regular .env file: {env_path}") from exc
        raise ValueError(f"Could not read .env file {env_path}: {redact_text(str(exc))}") from exc

    fd_open = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular .env file: {env_path}")
        if st.st_size > MAX_ENV_FILE_BYTES:
            raise ValueError(f".env file exceeds size limit ({st.st_size} > {MAX_ENV_FILE_BYTES} bytes).")
        with os.fdopen(fd, "rb") as handle:
            fd_open = False
            raw_bytes = handle.read(MAX_ENV_FILE_BYTES + 1)
    finally:
        if fd_open:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw_bytes) > MAX_ENV_FILE_BYTES:
        raise ValueError(f".env file exceeds size limit ({MAX_ENV_FILE_BYTES} bytes).")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f".env file is not valid UTF-8: {env_path}") from exc

    return dict(dotenv_values(stream=io.StringIO(text)))


def _lookup_env_setting(env_vals: Dict[str, Optional[str]], key: str) -> Optional[str]:
    """Return explicit file assignment (including empty string) when key is present, else `os.getenv`."""
    if key in env_vals:
        val = env_vals[key]
        return "" if val is None else val
    return os.getenv(key)


# ─── Loaders ─────────────────────────────────────────────────────────────────

def load_from_env(env_path: Optional[Path] = None) -> ConfigManager:
    """
    Load configuration from a `.env` file (with exported `os.environ` fallback for keys absent from the file).
    """
    target_path = Path(env_path or ".env")
    env_vals = _read_bounded_env_file(target_path)

    def _get(key: str, default: str = "") -> str:
        val = _lookup_env_setting(env_vals, key)
        return default if val is None else val

    try:
        raw_inc = _lookup_env_setting(env_vals, "DISCORD_INCLUDE_FLAG")
        config = CTFdConfig(
            ctf_url=_get("CTF_URL", ""),
            ctf_token=_get("CTF_TOKEN", ""),
            ctf_name=_get("CTF_NAME", ""),
            poll_interval=_parse_env_int(
                _lookup_env_setting(env_vals, "POLL_INTERVAL"),
                "POLL_INTERVAL",
                30,
                min_value=5,
                max_value=3600,
            ),
            api_timeout=_parse_env_int(
                _lookup_env_setting(env_vals, "API_TIMEOUT"),
                "API_TIMEOUT",
                15,
                min_value=1,
                max_value=120,
            ),
            max_retries=_parse_env_int(
                _lookup_env_setting(env_vals, "MAX_RETRIES"),
                "MAX_RETRIES",
                3,
                min_value=0,
                max_value=10,
            ),
            log_level=_get("LOG_LEVEL", "INFO"),
            discord_webhook_url=_lookup_env_setting(env_vals, "DISCORD_WEBHOOK_URL"),
            discord_include_flag=(
                True if raw_inc is None or raw_inc.strip() == "" else validate_discord_include_flag_value(raw_inc)
            ),
            llm_api_key=_get("LLM_API_KEY", ""),
            flag_format=_get("FLAG_FORMAT", ""),
        )
    except (ValueError, TypeError) as e:
        raise ValueError(
            f"Configuration validation failed: {redact_text(str(e))}\n"
            "Please check your .env file."
        ) from e

    logger.debug("Loaded config from .env: %s", target_path)
    return ConfigManager(config)


def _read_workspace_raw_dict(config_path: Path) -> Dict[str, Any]:
    """Read and validate that `.ctf_config.json` is a regular JSON object (not null/list/malformed)."""
    if not os.path.lexists(config_path):
        raise FileNotFoundError(f"Workspace config not found: {config_path}")
    try:
        raw = read_safe_json_file(config_path, max_bytes=MAX_WORKSPACE_CONFIG_BYTES)
    except json.JSONDecodeError as e:
        raise WorkspaceConfigError(f"Malformed {config_path.name}: {e}") from e
    except ValueError as e:
        raise WorkspaceConfigError(f"Invalid {config_path.name}: {redact_text(str(e))}") from e
    if not isinstance(raw, dict):
        kind = "null" if raw is None else type(raw).__name__
        raise WorkspaceConfigError(f"Invalid {config_path.name}: expected JSON object, got {kind}.")
    return raw


def load_from_workspace(config_path: Path) -> ConfigManager:
    """
    Load and validate configuration from a `.ctf_config.json` workspace file.
    """
    config_path = Path(config_path)
    raw = _read_workspace_raw_dict(config_path)

    try:
        raw_inc = raw.get("discord_include_flag", True)
        config = CTFdConfig(
            ctf_url=raw.get("ctf_url", ""),
            ctf_token=raw.get("ctf_token", ""),
            ctf_name=raw.get("ctf_name", ""),
            poll_interval=_parse_config_int(raw, "poll_interval", 30, min_value=5, max_value=3600),
            api_timeout=_parse_config_int(raw, "api_timeout", 15, min_value=1, max_value=120),
            max_retries=_parse_config_int(raw, "max_retries", 3, min_value=0, max_value=10),
            log_level=raw.get("log_level", "INFO"),
            discord_webhook_url=raw.get("discord_webhook_url"),
            discord_include_flag=True if raw_inc is None else raw_inc,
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
            f"Workspace config validation failed ({config_path}): {redact_text(str(e))}\n"
            f"Check {config_path}"
        ) from e

    logger.debug("Loaded config from workspace: %s", config_path)
    return ConfigManager(config)


def resolve_config(env_path: Optional[Path] = None) -> ConfigManager:
    """
    Resolve configuration using one authoritative source-selection contract:
      1. Explicit `env_path` (`--env`) — exclusive; missing/invalid fails without workspace fallback.
      2. Workspace `.ctf_config.json` — authoritative when present and declares an event (`ctf_url`)
         or is malformed/null/invalid. Falls back to `.env` only when `.ctf_config.json` is valid
         and omits `ctf_url`.
      3. Default `.env` in current working directory.
    """
    if env_path is not None:
        return load_from_env(env_path)

    from ctfshitcli.workspace_manager import WORKSPACE_CONFIG_FILENAME, find_workspace_root

    workspace_root = find_workspace_root()
    if workspace_root is not None:
        workspace_config = workspace_root / WORKSPACE_CONFIG_FILENAME
        raw = _read_workspace_raw_dict(workspace_config)
        ws_include_flag: Optional[bool] = None
        ws_url: Optional[str] = None
        try:
            # Validate non-URL workspace settings up front so invalid settings fail closed.
            _parse_config_int(raw, "poll_interval", 30, min_value=5, max_value=3600)
            _parse_config_int(raw, "api_timeout", 15, min_value=1, max_value=120)
            _parse_config_int(raw, "max_retries", 3, min_value=0, max_value=10)
            if "discord_include_flag" in raw and raw["discord_include_flag"] is not None:
                ws_include_flag = validate_discord_include_flag_value(raw["discord_include_flag"])
            if "ctf_url" in raw:
                ws_url = validate_ctf_url_value(raw["ctf_url"])
        except ValueError as exc:
            raise WorkspaceConfigError(str(exc)) from exc

        if ws_url is not None:
            try:
                mgr = load_from_workspace(workspace_config)
                logger.info("Using workspace config: %s", workspace_config)
                return mgr
            except WorkspaceConfigError:
                raise
            except (FileNotFoundError, ValueError) as exc:
                # Only allow .env fallback if .env resolves to the exact same event origin
                # and does not weaken explicit workspace flag-privacy settings.
                try:
                    env_mgr = load_from_env(None)
                except (FileNotFoundError, ValueError):
                    raise WorkspaceConfigError(str(exc)) from exc
                ws_origin = parse_http_origin(ws_url, allow_userinfo=True)
                env_origin = parse_http_origin(env_mgr.ctf_url, allow_userinfo=True)
                if (ws_origin.scheme, ws_origin.host, ws_origin.port) != (
                    env_origin.scheme,
                    env_origin.host,
                    env_origin.port,
                ):
                    raise WorkspaceConfigError(str(exc)) from exc
                if ws_include_flag is False and env_mgr.discord_include_flag is not False:
                    raise WorkspaceConfigError(str(exc)) from exc
                logger.warning("Workspace config invalid, falling back to .env: %s", redact_text(str(exc)))
                return env_mgr
        # Valid workspace JSON without `ctf_url`: allow `.env` fallback only if `.env` exists.
        logger.warning(
            "Workspace config %s omits 'ctf_url'; falling back to .env.",
            workspace_config,
        )

    return load_from_env(None)


def resolve_event_url(
    env_path: Optional[Path] = None,
    workspace_root: Optional[Path] = None,
) -> Optional[str]:
    """
    Resolve the non-secret CTFd event URL using the exact same source precedence
    as `resolve_config()` without requiring `ctf_token` or mutating `os.environ`.
    """
    if env_path is not None:
        ep = Path(env_path)
        env_vals = _read_bounded_env_file(ep)
        if "CTF_URL" in env_vals:
            raw_url = env_vals["CTF_URL"]
            if raw_url is None or not raw_url.strip():
                raise ValueError(f"Invalid CTF_URL in {ep}: value must not be empty.")
            return validate_ctf_url_value(raw_url)
        exported = os.getenv("CTF_URL")
        if exported is not None:
            if not exported.strip():
                raise ValueError("Invalid exported CTF_URL: value must not be empty.")
            return validate_ctf_url_value(exported)
        return None

    from ctfshitcli.workspace_manager import WORKSPACE_CONFIG_FILENAME, find_workspace_root

    root = workspace_root or find_workspace_root()
    if root is not None:
        ws_cfg = Path(root) / WORKSPACE_CONFIG_FILENAME
        if os.path.lexists(ws_cfg):
            raw = _read_workspace_raw_dict(ws_cfg)
            if "ctf_url" in raw:
                return validate_ctf_url_value(raw["ctf_url"])

    default_env = Path(".env")
    if os.path.lexists(default_env):
        env_vals = _read_bounded_env_file(default_env)
        if "CTF_URL" in env_vals:
            raw_url = env_vals["CTF_URL"]
            if raw_url is None or not raw_url.strip():
                raise ValueError("Invalid CTF_URL in .env: value must not be empty.")
            return validate_ctf_url_value(raw_url)

    exported = os.getenv("CTF_URL")
    if exported is not None:
        if not exported.strip():
            raise ValueError("Invalid exported CTF_URL: value must not be empty.")
        return validate_ctf_url_value(exported)

    return None


# ── Backward-compat alias ─────────────────────────────────────────────────────

def load_config(env_path: Optional[Path] = None) -> ConfigManager:
    """
    Legacy convenience function — loads from .env.
    New code should prefer resolve_config().
    """
    return load_from_env(env_path)
