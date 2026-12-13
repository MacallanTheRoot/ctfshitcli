"""
Discord Notifier Module (v3.0)
Sends flag-solved notifications to a Discord channel via webhook.

Design & Privacy:
  - Completely independent of CTFdAPIClient (different base URL).
  - Fire-and-forget for non-cancellation errors so a Discord outage never
    breaks the main CTF workflow or remote acceptance / history persistence.
  - Enforces bounded payload serialization, finite monotonic request deadlines,
    bounded error-body reads, redirect rejection, and credential/flag redaction.
  - Note: A configured Discord webhook is an external destination, and Discord
    spoilers (`||...||`) are UI formatting rather than encryption or access
    control. Pass `include_flag=False` (or set `discord_include_flag=false`)
    to omit the flag string from outbound notifications.
"""

from __future__ import annotations

import asyncio
import logging
import math
from typing import Any, Optional

import aiohttp

from ctfshitcli.security import (
    encode_bounded_json,
    redact_text,
    strip_control_chars,
    validate_discord_webhook_url,
)

logger = logging.getLogger(__name__)

# Discord embed colour codes
_COLOUR_CORRECT = 0x57F287   # Green  — correct flag
_COLOUR_WATCH   = 0xFEE75C   # Yellow — auto-captured by watch daemon

DISCORD_REQUEST_TIMEOUT_SECONDS = 10.0
DISCORD_MAX_ERROR_BYTES = 4_096
DISCORD_MAX_PAYLOAD_BYTES = 8_192
MAX_DISCORD_NAME_CHARS = 200
MAX_DISCORD_CATEGORY_CHARS = 100
MAX_DISCORD_POINTS_CHARS = 32
MAX_DISCORD_FLAG_CHARS = 512


def _sanitize_embed_text(value: Any, *, max_chars: int, fallback: str = "—") -> str:
    """Coerce arbitrary values to single-line safe embed text without control chars or Markdown breaks."""
    if value is None:
        return fallback
    cleaned = strip_control_chars(str(value)).strip()
    if not cleaned:
        return fallback
    cleaned = cleaned.replace("`", "'").replace("||", "| |")
    if len(cleaned) > max_chars:
        cleaned = cleaned[: max(1, max_chars - 1)] + "…"
    return cleaned


async def send_flag_notification(
    webhook_url: str,
    challenge_name: Any,
    challenge_id: Any,
    category: Any,
    points: Any,
    flag: Any,
    source: str = "submit",
    *,
    include_flag: bool = True,
    timeout: float = DISCORD_REQUEST_TIMEOUT_SECONDS,
) -> None:
    """
    Send a flag-solved notification to Discord via webhook embed.

    Propagates `asyncio.CancelledError`; isolates all other errors and redacts
    both webhook credentials and the submitted flag from diagnostic logs.
    """
    if not webhook_url:
        logger.debug("discord_webhook_url not configured — skipping notification")
        return

    raw_flag = str(flag) if flag is not None else ""
    sensitive = tuple(s for s in (str(webhook_url), raw_flag) if s)

    try:
        validated_url = validate_discord_webhook_url(webhook_url)
    except ValueError:
        logger.warning("Discord notification skipped: invalid discord_webhook_url (value redacted)")
        return

    sensitive = tuple(s for s in (str(webhook_url), validated_url, raw_flag) if s)

    eff_timeout = DISCORD_REQUEST_TIMEOUT_SECONDS
    if not isinstance(timeout, bool) and isinstance(timeout, (int, float)):
        num_timeout = float(timeout)
        if math.isfinite(num_timeout) and num_timeout > 0.0:
            eff_timeout = num_timeout

    colour = _COLOUR_CORRECT if source == "submit" else _COLOUR_WATCH
    icon = "🚩" if source == "submit" else "🤖"
    footer = "CTFd CLI — ctf submit" if source == "submit" else "CTFd CLI — ctf watch daemon"

    safe_name = _sanitize_embed_text(challenge_name, max_chars=MAX_DISCORD_NAME_CHARS, fallback="Unknown")
    safe_id = _sanitize_embed_text(challenge_id, max_chars=MAX_DISCORD_POINTS_CHARS, fallback="?")
    safe_cat = _sanitize_embed_text(category, max_chars=MAX_DISCORD_CATEGORY_CHARS, fallback="—")
    safe_pts = _sanitize_embed_text(points, max_chars=MAX_DISCORD_POINTS_CHARS, fallback="0")
    safe_flag = _sanitize_embed_text(flag, max_chars=MAX_DISCORD_FLAG_CHARS, fallback="—")

    fields = [
        {"name": "Challenge", "value": f"`{safe_name}` (#{safe_id})", "inline": True},
        {"name": "Category", "value": safe_cat, "inline": True},
        {"name": "Points", "value": safe_pts, "inline": True},
    ]
    if include_flag:
        fields.append({"name": "Flag", "value": f"||`{safe_flag}`||", "inline": False})

    embed = {
        "title": f"{icon} Challenge Solved!",
        "color": colour,
        "fields": fields,
        "footer": {"text": footer},
    }

    payload = {
        "embeds": [embed],
        "allowed_mentions": {"parse": []},
    }

    try:
        encoded_payload = encode_bounded_json(
            payload,
            max_bytes=DISCORD_MAX_PAYLOAD_BYTES,
            indent=None,
            ensure_ascii=True,
            label="discord_webhook_payload",
        ).encode("utf-8")
    except ValueError as exc:
        logger.warning(
            "Discord notification skipped (payload invalid): %s",
            redact_text(str(exc), extra_secrets=sensitive),
        )
        return

    async def _post_once() -> None:
        async with aiohttp.ClientSession(
            cookie_jar=aiohttp.DummyCookieJar(),
            trust_env=False,
        ) as session:
            async with session.post(
                validated_url,
                data=encoded_payload,
                headers={"Content-Type": "application/json", "Connection": "close"},
                timeout=aiohttp.ClientTimeout(total=eff_timeout),
                allow_redirects=False,
            ) as resp:
                if resp.status == 204:
                    logger.info(
                        "Discord notification sent for '%s' (source: %s)",
                        redact_text(safe_name, extra_secrets=sensitive),
                        source,
                    )
                elif resp.status in (301, 302, 303, 307, 308):
                    logger.warning(
                        "Discord notification aborted: unexpected redirect HTTP %s (value redacted)",
                        resp.status,
                    )
                else:
                    raw_body = await resp.content.read(DISCORD_MAX_ERROR_BYTES)
                    body_text = strip_control_chars(
                        redact_text(
                            raw_body.decode("utf-8", errors="replace"),
                            extra_secrets=sensitive,
                        )
                    )
                    logger.warning(
                        "Discord webhook returned HTTP %s: %s",
                        resp.status,
                        body_text[:200],
                    )

    try:
        await asyncio.wait_for(_post_once(), timeout=eff_timeout)
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        logger.warning(
            "Discord notification timed out after %.2fs for '%s'",
            eff_timeout,
            redact_text(safe_name, extra_secrets=sensitive),
        )
    except aiohttp.ClientError as e:
        logger.warning(
            "Discord notification failed (network): %s",
            redact_text(str(e), extra_secrets=sensitive),
        )
    except Exception as e:
        logger.warning(
            "Discord notification failed (unexpected): %s",
            redact_text(str(e), extra_secrets=sensitive),
        )
