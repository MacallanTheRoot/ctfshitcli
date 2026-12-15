"""Targeted behavior tests for uncovered branches in output_json, config_validators, diagnostics, and status."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path

import pytest

from ctfshitcli.config_validators import (
    validate_config_int_value,
    validate_ctf_name_value,
    validate_ctf_token_value,
    validate_ctf_url_value,
    validate_discord_include_flag_value,
    validate_discord_webhook_value,
    validate_flag_format_value,
    validate_llm_api_key_value,
    validate_log_level_value,
)
from ctfshitcli.output_json import _sanitize_primitive, emit_json_document, utf8_safe_display
from ctfshitcli.services.diagnostics import run_local_diagnostics
from ctfshitcli.services.status import collect_workspace_status
from ctfshitcli.workspace_manager import init_workspace


@pytest.mark.unit
def test_output_json_sanitize_primitive_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    """_sanitize_primitive handles floats, lists, dicts, non-finite floats, and rejects bad types."""
    assert _sanitize_primitive(3.5, field_path="f") == 3.5
    assert _sanitize_primitive([1, "ctfd_secret_abc"], field_path="arr") == [1, "[REDACTED]"]
    assert _sanitize_primitive({"k": "val"}, field_path="obj") == {"k": "val"}

    with pytest.raises(ValueError, match="Non-finite float"):
        _sanitize_primitive(math.nan, field_path="bad_float")
    with pytest.raises(TypeError, match="Non-string JSON object key"):
        _sanitize_primitive({1: "v"}, field_path="bad_key")
    with pytest.raises(TypeError, match="Unsupported object type"):
        _sanitize_primitive(object(), field_path="bad_obj")

    # Lone non-surrogateescape surrogate (e.g. U+D800)
    assert utf8_safe_display("a\ud800b") == "a\\ud800b"

    # Fallback emit_json_document when sys.stdout has no .buffer
    class _NoBufStdout:
        def __init__(self) -> None:
            self.chunks: list[str] = []

        def write(self, s: str) -> int:
            self.chunks.append(s)
            return len(s)

        def flush(self) -> None:
            pass

    fake = _NoBufStdout()
    monkeypatch.setattr("sys.stdout", fake)
    emit_json_document({"ok": True})
    assert json.loads("".join(fake.chunks)) == {"ok": True}


@pytest.mark.unit
def test_config_validators_type_and_control_char_branches() -> None:
    """Validators reject non-strings, control characters, and handle None/blank edge cases."""
    with pytest.raises(ValueError, match="string"):
        validate_ctf_url_value(123)
    with pytest.raises(ValueError, match="whitespace or control"):
        validate_ctf_url_value("https://ctf.example.com\x07")
    with pytest.raises(ValueError, match="non-empty string"):
        validate_ctf_token_value(123)
    with pytest.raises(ValueError, match="control characters"):
        validate_ctf_token_value("tok\x00en")
    assert validate_ctf_name_value(None) == ""
    with pytest.raises(ValueError, match="string"):
        validate_ctf_name_value(123)
    with pytest.raises(ValueError, match="LOG_LEVEL"):
        validate_log_level_value(123)
    assert validate_flag_format_value(None) == ""
    with pytest.raises(ValueError, match="string"):
        validate_flag_format_value(123)
    with pytest.raises(ValueError, match="control characters"):
        validate_flag_format_value("CTF{}\x07")
    assert validate_llm_api_key_value(None) == ""
    with pytest.raises(ValueError, match="string"):
        validate_llm_api_key_value(123)
    with pytest.raises(ValueError, match="control characters"):
        validate_llm_api_key_value("key\x07")
    assert validate_discord_webhook_value("   ") is None
    with pytest.raises(ValueError, match="HTTPS Discord"):
        validate_discord_webhook_value(123)
    assert validate_discord_include_flag_value("on") is True
    assert validate_discord_include_flag_value("off") is False
    with pytest.raises(ValueError, match="expected integer"):
        validate_config_int_value([], "api_timeout", min_value=1, max_value=120)


@pytest.mark.unit
def test_diagnostics_and_status_additional_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise diagnostics/status branches for invalid workspace JSON, permissive perms, and broken symlink."""
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.com", "ctfd_tok")

    # Permissive .ctf_config.json mode triggers filesystem_permissions warning
    if os.name == "posix":
        os.chmod(ws / ".ctf_config.json", 0o644)
    doc = run_local_diagnostics(cwd=ws)
    by_id = {c.id: c for c in doc.checks}
    assert by_id["filesystem_permissions"].severity.value == "WARNING"

    # Non-object .ctf_config.json triggers error in both diagnostics and status
    ws_bad = tmp_path / "ws_bad"
    ws_bad.mkdir()
    (ws_bad / ".ctf_config.json").write_text("[]", encoding="utf-8")
    st_bad = collect_workspace_status(cwd=ws_bad)
    assert st_bad.exit_code == 1
    assert st_bad.config_source == "invalid"

    # Broken symlink .ctf_config.json in status -> workspace_found=False, config_source="invalid"
    ws_sym = tmp_path / "ws_sym"
    ws_sym.mkdir()
    (ws_sym / ".ctf_config.json").symlink_to(tmp_path / "nonexistent.json")
    st_sym = collect_workspace_status(cwd=ws_sym)
    assert st_sym.workspace_found is False
    assert st_sym.config_source == "invalid"

    # Exported CTF_URL with invalid value when workspace omits ctf_url
    ws_nourl = tmp_path / "ws_nourl"
    ws_nourl.mkdir()
    (ws_nourl / ".ctf_config.json").write_text(json.dumps({"ctf_name": "NoUrl"}), encoding="utf-8")
    monkeypatch.setenv("CTF_URL", "not-a-url")
    st_nourl = collect_workspace_status(cwd=ws_nourl)
    assert st_nourl.exit_code == 1
    assert st_nourl.config_source == "invalid"
