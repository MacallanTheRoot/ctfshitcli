"""Pure-Python configuration value validators (zero Pydantic dependency)."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from ctfshitcli.exceptions import WorkspaceConfigError
from ctfshitcli.security import (
    parse_http_origin,
    sanitize_url,
    validate_discord_webhook_url,
)

logger = logging.getLogger(__name__)

MAX_ENV_FILE_BYTES = 1024 * 1024
MAX_WORKSPACE_CONFIG_BYTES = 1024 * 1024
_VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR"})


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
        raise ValueError("CTF URL must not contain whitespace or control characters")
    if not (v.startswith("https://") or v.startswith("http://")):
        raise ValueError("CTF URL must start with http:// or https://")

    try:
        parse_http_origin(v, allow_userinfo=True)
    except ValueError as exc:
        raise ValueError("Invalid CTF URL: must be a valid http:// or https:// origin with a hostname") from exc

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
        raise ValueError(f"LOG_LEVEL must be one of {sorted(_VALID_LOG_LEVELS)}")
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
        raise ValueError("Invalid flag_format: expected '{}' placeholder (e.g. 'CTF{}')")
    prefix = cleaned.split("{", 1)[0]
    if not prefix:
        raise ValueError("Invalid flag_format: prefix before '{' must not be empty")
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
    raise ValueError(f"discord_include_flag must be a boolean (true/false), got invalid {type(raw).__name__}")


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
        raise ValueError(f"Invalid setting '{field_name}': expected integer, got {type(raw).__name__}")
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped or not (stripped.lstrip("+-").isdigit()):
            raise ValueError(f"Invalid setting '{field_name}': expected integer, got invalid str")
        val = int(stripped)
    elif isinstance(raw, int):
        val = raw
    else:
        raise ValueError(f"Invalid setting '{field_name}': expected integer, got {type(raw).__name__}")
    if val < min_value or val > max_value:
        raise ValueError(
            f"Invalid setting '{field_name}': expected integer between {min_value} and {max_value}"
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
