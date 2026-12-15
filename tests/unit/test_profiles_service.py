"""Unit tests for local workspace profile organization service (T6.6)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from ctfshitcli.models import ProfileLimits
from ctfshitcli.services.profiles import (
    PROFILE_SCHEMA_VERSION,
    add_profile,
    get_default_profiles_path,
    list_profiles,
    remove_profile,
    resolve_profile_workspace,
    show_profile,
    use_profile,
    validate_profile_description,
    validate_profile_name,
    validate_profile_workspace_path,
)
from ctfshitcli.workspace_manager import init_workspace


def _make_ws(ws: Path, *, url: str = "https://ctf.example.com", name: str = "DemoCTF") -> dict[str, str]:
    secrets = {
        "token": "ctfd_CANARY_PROFILE_TOK_1122",
        "llm": "AIzaSyCanaryProfileLlmKey123456",
        "discord": "https://discord.com/api/webhooks/123456789012345678/CanaryProfileHook",
    }
    ws.mkdir(parents=True, exist_ok=True)
    init_workspace(ws, url, secrets["token"], name)
    cfg_path = ws / ".ctf_config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["llm_api_key"] = secrets["llm"]
    cfg["discord_webhook_url"] = secrets["discord"]
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    if os.name == "posix":
        os.chmod(cfg_path, 0o600)
    return secrets


@pytest.mark.unit
def test_profile_validators_reject_unsafe_inputs(tmp_path: Path) -> None:
    """Profile name, description, and workspace path validators reject unsafe/ambiguous inputs."""
    assert validate_profile_name("ctf-2026_1.main") == "ctf-2026_1.main"
    for bad_name in ("", ".", "..", "../evil", "a/b", "has space", "-dash", "bad\nline"):
        with pytest.raises(ValueError):
            validate_profile_name(bad_name)

    with pytest.raises(ValueError, match="credential-like"):
        validate_profile_description("my token ctfd_secret_value_123")
    with pytest.raises(ValueError, match="exceeds limit"):
        validate_profile_description("x" * 201)

    # Relative path rejected
    with pytest.raises(ValueError, match="absolute"):
        validate_profile_workspace_path(Path("relative/ws"))

    # Symlink workspace rejected
    real_ws = tmp_path / "real_ws"
    _make_ws(real_ws)
    sym_ws = tmp_path / "sym_ws"
    sym_ws.symlink_to(real_ws)
    with pytest.raises(ValueError, match="symlink"):
        validate_profile_workspace_path(sym_ws)

    # Symlink .ctf_config.json rejected
    ws_sym_cfg = tmp_path / "ws_sym_cfg"
    ws_sym_cfg.mkdir()
    (ws_sym_cfg / ".ctf_config.json").symlink_to(real_ws / ".ctf_config.json")
    with pytest.raises(ValueError, match="symlink"):
        validate_profile_workspace_path(ws_sym_cfg)


@pytest.mark.unit
def test_profile_lifecycle_permissions_and_zero_credential_copy(tmp_path: Path) -> None:
    """add/use/show/list/remove persist 0o600 JSON without credentials or deleting workspaces."""
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    sec_a = _make_ws(ws_a, url="https://a.ctf.example", name="EventA")
    sec_b = _make_ws(ws_b, url="https://b.ctf.example", name="EventB")

    reg_path = tmp_path / "cfg" / "ctfshitcli" / "profiles.json"

    res1 = add_profile(
        "alpha",
        ws_a,
        description="Primary event",
        default_flat=True,
        activate=True,
        registry_path=reg_path,
    )
    assert res1.action == "added"
    assert res1.active_profile == "alpha"

    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(reg_path).st_mode) == 0o600
        assert stat.S_IMODE(os.lstat(reg_path.parent).st_mode) == 0o700

    # No silent overwrite without force=True
    with pytest.raises(FileExistsError):
        add_profile("alpha", ws_b, registry_path=reg_path)

    res2 = add_profile("beta", ws_b, registry_path=reg_path)
    assert res2.action == "added"
    assert res2.active_profile == "alpha"

    # Zero credentials in profiles.json
    raw_reg_text = reg_path.read_text(encoding="utf-8")
    raw_reg = json.loads(raw_reg_text)
    assert raw_reg["schema_version"] == PROFILE_SCHEMA_VERSION
    for sec in (*sec_a.values(), *sec_b.values()):
        assert sec not in raw_reg_text

    # Switch active profile
    used = use_profile("beta", registry_path=reg_path)
    assert used.active_profile == "beta"
    assert resolve_profile_workspace("alpha", registry_path=reg_path) == ws_a.resolve()

    shown = show_profile(registry_path=reg_path)
    assert shown.entry.name == "beta"
    assert shown.is_active is True
    assert shown.event_name == "EventB"
    assert shown.event_origin == "https://b.ctf.example:443"

    listed = list_profiles(registry_path=reg_path)
    assert listed.active_profile == "beta"
    assert [p.entry.name for p in listed.profiles] == ["alpha", "beta"]

    # Remove does not delete workspace files
    removed = remove_profile("beta", registry_path=reg_path)
    assert removed.action == "removed"
    assert removed.active_profile is None
    assert (ws_b / ".ctf_config.json").exists()

    # Limits check
    with pytest.raises(ValueError, match="maximum limit"):
        add_profile("gamma", ws_b, registry_path=reg_path, limits=ProfileLimits(max_profiles=1))


@pytest.mark.unit
def test_xdg_config_home_and_forbidden_keys_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_default_profiles_path validates XDG_CONFIG_HOME and _load_registry rejects credential keys."""
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/path")
    with pytest.raises(ValueError, match="absolute"):
        get_default_profiles_path()

    xdg_dir = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_dir))
    reg_path = get_default_profiles_path()
    assert reg_path == xdg_dir / "ctfshitcli" / "profiles.json"

    reg_path.parent.mkdir(parents=True)
    reg_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "active_profile": "bad",
                "profiles": {
                    "bad": {
                        "name": "bad",
                        "workspace_path": str(tmp_path),
                        "ctf_token": "should_never_exist",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Forbidden credential field"):
        list_profiles(registry_path=reg_path)

    # use/remove on missing registry raises KeyError cleanly without FileNotFoundError
    missing_reg = tmp_path / "nonexistent_cfg" / "profiles.json"
    with pytest.raises(KeyError, match="does not exist"):
        use_profile("alpha", registry_path=missing_reg)
    with pytest.raises(KeyError, match="does not exist"):
        remove_profile("alpha", registry_path=missing_reg)


@pytest.mark.unit
def test_add_profile_tolerates_concurrent_parent_dir_creation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4932457416: Concurrent creation of profile config directory does not fail add_profile."""
    ws = tmp_path / "ws_conc"
    _make_ws(ws)
    reg_path = tmp_path / "conc_cfg" / "ctfshitcli" / "profiles.json"

    orig_mkdir = Path.mkdir

    def _racy_mkdir(self: Path, *args, **kwargs) -> None:
        if self == reg_path.parent:
            orig_mkdir(self, *args, **kwargs)
            raise FileExistsError(17, "File exists", str(self))
        return orig_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", _racy_mkdir)
    res = add_profile("conc", ws, registry_path=reg_path)
    assert res.action == "added"
    assert reg_path.exists()


@pytest.mark.unit
def test_non_string_description_rejected_and_resolve_profile_entry(
    tmp_path: Path,
) -> None:
    """Non-string description in tampered profiles.json raises ValueError; resolve_profile_entry returns entry."""
    from ctfshitcli.services.profiles import resolve_profile_entry

    ws = tmp_path / "ws_entry"
    _make_ws(ws)
    reg_path = tmp_path / "cfg" / "profiles.json"

    add_profile("entry_p", ws, default_flat=True, description="Test", registry_path=reg_path)
    resolved_ws, entry = resolve_profile_entry("entry_p", registry_path=reg_path)
    assert resolved_ws == ws.resolve()
    assert entry.default_flat is True
    assert entry.description == "Test"

    # Tamper description to an integer
    data = json.loads(reg_path.read_text(encoding="utf-8"))
    data["profiles"]["entry_p"]["description"] = 123
    reg_path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="Profile description must be a string"):
        list_profiles(registry_path=reg_path)
