"""Unit tests for EN/TR localization catalogue and EMBER/OBSIDIAN terminal theme (`T6.8`, `T6.9`)."""

from __future__ import annotations

import io

import pytest
from rich.console import Console

from ctfshitcli import ui_renderer
from ctfshitcli.i18n import (
    CATALOGUES,
    DEFAULT_LANGUAGE,
    LANG_ENV_VAR,
    get_language,
    language_context,
    resolve_language,
    t,
    validate_catalogue_completeness,
)
from ctfshitcli.terminal_theme import (
    ASCII_GLYPHS,
    PALETTE_COPPER,
    PALETTE_EMBER,
    PALETTE_OBSIDIAN,
    PALETTE_PRIMARY_TEXT,
    PALETTE_SURFACE,
    THEME_TOKENS,
    UNICODE_GLYPHS,
    glyphs_for_console,
)


@pytest.mark.unit
def test_catalogue_completeness_and_turkish_unicode() -> None:
    """EN and TR catalogues have 100% key parity, placeholder parity, and valid Turkish Unicode."""
    issues = validate_catalogue_completeness()
    assert issues == (), f"Catalogue completeness issues: {issues}"
    assert set(CATALOGUES.keys()) == {"en", "tr"}
    assert len(CATALOGUES["en"]) >= 80

    # Verify Turkish translations contain proper Turkish diacritics (not ASCII-stripped)
    tr_blob = " ".join(CATALOGUES["tr"].values())
    for ch in ("ç", "ğ", "ı", "İ", "ö", "ş", "ü"):
        assert ch in tr_blob, f"Expected Turkish Unicode char {ch!r} in TR catalogue"


@pytest.mark.unit
def test_language_precedence_and_deterministic_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Language resolution honors `--lang` > `CTF_LANG` > `'en'` and never infers from LANG/LC_ALL."""
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    monkeypatch.setenv("LC_ALL", "tr_TR.UTF-8")
    monkeypatch.delenv(LANG_ENV_VAR, raising=False)

    assert resolve_language() == DEFAULT_LANGUAGE == "en"
    assert get_language() == "en"

    # CTF_LANG overrides default
    monkeypatch.setenv(LANG_ENV_VAR, "TR")
    assert resolve_language() == "tr"

    # Explicit CLI --lang overrides CTF_LANG
    assert resolve_language("en") == "en"

    # Invalid CTF_LANG falls back deterministically to 'en'
    monkeypatch.setenv(LANG_ENV_VAR, "fr")
    assert resolve_language() == "en"

    # Invalid explicit CLI lang raises ValueError
    with pytest.raises(ValueError, match="Unsupported language"):
        resolve_language("de")

    # ContextVar resets cleanly
    with language_context("tr"):
        assert get_language() == "tr"
        assert t("status.title") == "Çalışma Alanı Durumu"
        # Missing key falls back to key itself deterministically
        assert t("nonexistent.key") == "nonexistent.key"
    assert get_language() == "en"


@pytest.mark.unit
def test_ember_obsidian_tokens_and_accessibility_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Theme tokens preserve EMBER/OBSIDIAN palette, ASCII/legacy fallbacks, narrow widths, and safety."""
    assert PALETTE_OBSIDIAN == "#0C0C0C"
    assert PALETTE_SURFACE == "#191919"
    assert PALETTE_EMBER == "#FF5A1F"
    assert PALETTE_COPPER == "#FF8B42"
    assert PALETTE_PRIMARY_TEXT == "#EAEAEA"
    # Never force background fill on primary text/border tokens
    assert "on #" not in str(THEME_TOKENS["brand"])
    assert "on #" not in str(THEME_TOKENS["heading"])

    # ASCII-only console uses ASCII_GLYPHS
    class _AsciiBuf(io.StringIO):
        @property
        def encoding(self) -> str:  # type: ignore[override]
            return "ascii"

    ascii_con = Console(file=_AsciiBuf(), force_terminal=False, width=80, safe_box=True)
    assert glyphs_for_console(ascii_con) is ASCII_GLYPHS

    # Legacy Windows uses ASCII_GLYPHS
    legacy_con = Console(file=io.StringIO(), force_terminal=False, legacy_windows=True, width=80, safe_box=True)
    assert glyphs_for_console(legacy_con) is ASCII_GLYPHS

    # Standard UTF-8 console uses UNICODE_GLYPHS
    utf8_con = Console(file=io.StringIO(), force_terminal=False, width=80)
    assert glyphs_for_console(utf8_con) is UNICODE_GLYPHS

    # Narrow terminal rendering (width=50) + markup/control-char injection safety
    narrow_buf = io.StringIO()
    narrow_con = Console(file=narrow_buf, force_terminal=False, width=50, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", narrow_con)
    ui_renderer.render_challenges_table(
        [
            {
                "id": 1,
                "name": "[red]Evil[/red]\x1b[31mName",
                "category": "web",
                "value": 100,
                "solved_by_me": True,
                "solved_by_team": False,
                "files": [],
            }
        ]
    )
    out = narrow_buf.getvalue()
    assert "\x1b" not in out
    assert "[red]Evil[/red]" in out
    assert "Solved" in out

    wide_buf = io.StringIO()
    wide_con = Console(file=wide_buf, force_terminal=False, width=100, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", wide_con)
    ui_renderer.render_challenges_table(
        [
            {
                "id": 1,
                "name": "[red]Evil[/red]\x1b[31mName",
                "category": "web",
                "value": 100,
                "solved_by_me": True,
                "solved_by_team": False,
                "files": [],
            }
        ]
    )
    wide_out = wide_buf.getvalue()
    assert "\x1b" not in wide_out
    assert "[red]Evil[/red]" in wide_out
    assert "Name" in wide_out

    # ASCII info glyph [i] is escaped so Rich does not parse it as an italic tag
    ascii_info_buf = io.StringIO()
    ascii_info_con = Console(file=ascii_info_buf, force_terminal=False, legacy_windows=True, width=80, color_system=None)
    monkeypatch.setattr(ui_renderer, "console", ascii_info_con)
    ui_renderer.render_info("Notice", "api_key=demo")
    assert "[i]" in ascii_info_buf.getvalue()

    # render_error does not double-redact structured values (no extra closing bracket)
    ui_renderer.render_error("Config Error", "Missing api_key=demo")
    err_out = ascii_info_buf.getvalue()
    assert "api_key=[REDACTED]" in err_out
    assert "[REDACTED]]" not in err_out
