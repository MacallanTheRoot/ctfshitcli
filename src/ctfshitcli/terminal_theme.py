"""Restrained EMBER / OBSIDIAN terminal presentation tokens and accessibility fallbacks (`T6.8`).

Uses optional Rich style tokens without forcing terminal background colors, and
provides deterministic ASCII/legacy-Windows glyph fallbacks and NO_COLOR support.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, Optional, Tuple

if TYPE_CHECKING:
    from rich.console import Console

# Reference EMBER / OBSIDIAN design tokens (never forced as terminal background fill)
PALETTE_OBSIDIAN: str = "#0C0C0C"
PALETTE_SURFACE: str = "#191919"
PALETTE_EMBER: str = "#FF5A1F"
PALETTE_COPPER: str = "#FF8B42"
PALETTE_PRIMARY_TEXT: str = "#EAEAEA"

# Restrained semantic presentation styles (default foreground preserved for light/dark readability)
THEME_TOKENS: Dict[str, Any] = {
    "brand": "bold #FF5A1F",
    "accent": "#FF5A1F",
    "accent_secondary": "#FF8B42",
    "heading": "bold #FF5A1F",
    "subheading": "bold #FF8B42",
    "border": "#FF5A1F",
    "border_subtle": "bright_black",
    "table_header": "bold #FF8B42",
    "points": "#FF8B42",
    "muted": "dim",
    "primary": "bold",
    "success": "bold green",
    "warning": "bold yellow",
    "error": "bold red",
    "info": "bold #FF8B42",
    "team": "bold blue",
    "category_cycle": (
        "#FF5A1F",
        "#FF8B42",
        "cyan",
        "yellow",
        "green",
        "blue",
        "magenta",
        "bright_cyan",
    ),
}


@dataclass(frozen=True)
class TerminalGlyphs:
    """Unicode and ASCII-safe terminal indicator glyphs."""

    flag: str
    solved: str
    team_solved: str
    unsolved: str
    success: str
    warning: str
    error: str
    info: str
    bullet: str
    dash: str
    arrow: str
    active: str


UNICODE_GLYPHS = TerminalGlyphs(
    flag="⚑",
    solved="✔",
    team_solved="✔",
    unsolved="○",
    success="✔",
    warning="⚠",
    error="✗",
    info="ℹ",
    bullet="·",
    dash="—",
    arrow="→",
    active="*",
)

ASCII_GLYPHS = TerminalGlyphs(
    flag="*",
    solved="[+]",
    team_solved="[T]",
    unsolved="[ ]",
    success="[OK]",
    warning="[!]",
    error="[X]",
    info="[i]",
    bullet="|",
    dash="-",
    arrow="->",
    active="*",
)


def is_ascii_mode(target_console: Any) -> bool:
    """Return True when the target Rich Console requires ASCII-only or legacy Windows fallback."""
    options = getattr(target_console, "options", None)
    if options is None:
        return False
    return bool(getattr(options, "ascii_only", False) or getattr(options, "legacy_windows", False))


def glyphs_for_console(target_console: Any) -> TerminalGlyphs:
    """Select Unicode or ASCII-safe indicator glyphs based on target console capabilities."""
    return ASCII_GLYPHS if is_ascii_mode(target_console) else UNICODE_GLYPHS


def create_console(*, file: Optional[Any] = None, width: Optional[int] = None) -> "Console":
    """Construct a Rich Console that respects NO_COLOR, TERM=dumb, and redirected streams."""
    from rich.console import Console

    return Console(highlight=False, file=file, width=width)


def category_palette() -> Tuple[str, ...]:
    """Return the restrained category accent cycle."""
    return tuple(THEME_TOKENS["category_cycle"])
