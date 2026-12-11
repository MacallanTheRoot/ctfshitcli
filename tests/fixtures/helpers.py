"""Shared test helper functions (kept separate from conftest.py)."""

from __future__ import annotations

import re

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences for terminal-independent assertions."""
    return _ANSI_RE.sub("", text)
