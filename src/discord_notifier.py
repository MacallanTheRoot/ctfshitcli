"""
Discord Notifier Module (v3.0)
Sends flag-solved notifications to a Discord channel via webhook.

Design:
  - Completely independent of CTFdAPIClient (different base URL).
  - Uses a rich Discord embed for a polished look.
  - Fire-and-forget: errors are logged but never propagate to the caller,
    so a Discord outage never breaks the main CTF workflow.
  - send_flag_notification() is the single public entry point; called by
    both 'ctf submit' (on correct answer) and 'ctf watch' (on flag capture).
"""

import logging
from typing import Optional

import aiohttp

from src.security import redact_text, strip_control_chars, validate_discord_webhook_url

logger = logging.getLogger(__name__)

# Discord embed colour codes
_COLOUR_CORRECT = 0x57F287   # Green  — correct flag
_COLOUR_WATCH   = 0xFEE75C   # Yellow — auto-captured by watch daemon


async def send_flag_notification(
    webhook_url: str,
    challenge_name: str,
    challenge_id: int,
    category: str,
    points: int,
    flag: str,
    source: str = "submit",
) -> None:
    """
    Send a flag-solved notification to Discord via webhook embed.

    Args:
        webhook_url:     Discord incoming webhook URL.
        challenge_name:  Human-readable challenge name.
        challenge_id:    CTFd challenge ID.
        category:        Challenge category string.
        points:          Point value of the challenge.
        flag:            The correct flag that was submitted.
        source:          "submit" (manual) or "watch" (auto-captured daemon).
                         Controls the embed colour and footer text.
    """
    if not webhook_url:
        logger.debug("discord_webhook_url not configured — skipping notification")
        return

    try:
        validated_url = validate_discord_webhook_url(webhook_url)
    except ValueError:
        logger.warning("Discord notification skipped: invalid discord_webhook_url (value redacted)")
        return

    colour  = _COLOUR_CORRECT if source == "submit" else _COLOUR_WATCH
    icon    = "🚩" if source == "submit" else "🤖"
    footer  = "CTFd CLI — ctf submit" if source == "submit" else "CTFd CLI — ctf watch daemon"

    embed = {
        "title": f"{icon} Challenge Solved!",
        "color": colour,
        "fields": [
            {"name": "Challenge",  "value": f"`{challenge_name}` (#{challenge_id})", "inline": True},
            {"name": "Category",   "value": category or "—",                          "inline": True},
            {"name": "Points",     "value": str(points),                              "inline": True},
            {"name": "Flag",       "value": f"||`{flag}`||",                          "inline": False},
        ],
        "footer": {"text": footer},
    }

    payload = {
        "embeds": [embed],
        "allowed_mentions": {"parse": []},
    }

    try:
        async with aiohttp.ClientSession(
            cookie_jar=aiohttp.DummyCookieJar(),
            trust_env=False,
        ) as session:
            async with session.post(
                validated_url,
                json=payload,
                timeout=aiohttp.ClientTimeout(total=10),
                allow_redirects=False,
            ) as resp:
                if resp.status == 204:
                    logger.info(
                        "Discord notification sent for '%s' (source: %s)",
                        strip_control_chars(challenge_name),
                        source,
                    )
                elif resp.status in (301, 302, 303, 307, 308):
                    logger.warning(
                        "Discord notification aborted: unexpected redirect HTTP %s (value redacted)",
                        resp.status,
                    )
                else:
                    raw_body = await resp.content.read(4096)
                    body_text = strip_control_chars(
                        redact_text(raw_body.decode("utf-8", errors="replace"), extra_secrets=(webhook_url, validated_url))
                    )
                    logger.warning(
                        "Discord webhook returned HTTP %s: %s",
                        resp.status,
                        body_text[:200],
                    )
    except aiohttp.ClientError as e:
        logger.warning(
            "Discord notification failed (network): %s",
            redact_text(str(e), extra_secrets=(webhook_url, validated_url)),
        )
    except Exception as e:
        logger.warning(
            "Discord notification failed (unexpected): %s",
            redact_text(str(e), extra_secrets=(webhook_url, validated_url)),
        )
