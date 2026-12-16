"""Unit tests for T7.6 positive-inclusion workspace export and validated import."""

from __future__ import annotations

import io
import json
import os
import tarfile
from pathlib import Path
from typing import Dict

import pytest

from ctfshitcli.models import PortabilityLimits
from ctfshitcli.output_json import serialize_export_result, serialize_import_result
from ctfshitcli.services.portability import (
    PORTABILITY_FORMAT_VERSION,
    export_workspace_bundle,
    import_workspace_bundle,
)
from ctfshitcli.workspace_manager import CHALLENGE_META_FILENAME, WORKSPACE_CONFIG_FILENAME


def _build_tar(path: Path, files: Dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))


def test_export_import_round_trip_unicode_and_privacy_exclusions(tmp_path: Path) -> None:
    ws = tmp_path / "src_ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text(
        json.dumps(
            {
                "event_name": "Kış CTF",
                "ctf_url": "https://user:pass@ctf.example.org",
                "api_token": "SECRET_TOKEN_123",
            }
        ),
        encoding="utf-8",
    )
    (ws / ".env").write_text("CTF_TOKEN=topsecret_env_token\n", encoding="utf-8")
    (ws / "ctf_cache.db").write_bytes(b"SQLite format 3\x00binary")

    cdir = ws / "Kripto" / "Şifre-Çözümü"
    cdir.mkdir(parents=True)
    (cdir / CHALLENGE_META_FILENAME).write_text(
        json.dumps(
            {
                "id": 7,
                "name": "Şifre Çözümü",
                "category": "Kripto",
                "solved": True,
                "flag": "CTF{never_export_this_flag}",
                "session_cookie": "never_export_cookie",
            }
        ),
        encoding="utf-8",
    )
    (cdir / "README.md").write_text("# Şifre Çözümü\nNotlar\n", encoding="utf-8")
    (cdir / "attempts.json").write_text('[{"flag": "CTF{attempt_secret}"}]', encoding="utf-8")
    (cdir / "payload.bin").write_bytes(b"\x89PNG\r\n\x1a\nbinary_blob")

    bundle = tmp_path / "bundle.tar.gz"
    dry_res = export_workspace_bundle(ws, bundle, dry_run=True)
    assert not dry_res.errors
    assert not bundle.exists()
    assert len(dry_res.files_included) == 3

    exp_res = export_workspace_bundle(ws, bundle)
    assert not exp_res.errors
    assert bundle.exists()
    assert exp_res.skipped_entries >= 4
    assert serialize_export_result(exp_res)["command"] == "export workspace"

    with tarfile.open(bundle, "r:gz") as tf:
        names = tf.getnames()
        assert "manifest.json" in names
        assert f"workspace/{WORKSPACE_CONFIG_FILENAME}" in names
        assert f"workspace/Kripto/Şifre-Çözümü/{CHALLENGE_META_FILENAME}" in names
        assert "workspace/Kripto/Şifre-Çözümü/README.md" in names
        assert all(".env" not in n and "attempts.json" not in n and "payload.bin" not in n and ".db" not in n for n in names)

        raw_blob = b"".join(
            tf.extractfile(m).read()  # type: ignore[union-attr]
            for m in tf.getmembers()
            if m.isreg()
        ).decode("utf-8")
        assert "CTF{never_export_this_flag}" not in raw_blob
        assert "SECRET_TOKEN_123" not in raw_blob
        assert "topsecret_env_token" not in raw_blob
        assert "never_export_cookie" not in raw_blob
        assert "user:pass@" not in raw_blob

    dest = tmp_path / "dest_ws"
    imp_dry = import_workspace_bundle(bundle, dest, dry_run=True)
    assert not imp_dry.errors
    assert not dest.exists()

    imp_res = import_workspace_bundle(bundle, dest)
    assert not imp_res.errors
    assert imp_res.files_written == 3
    assert (dest / "Kripto" / "Şifre-Çözümü" / "README.md").read_text(encoding="utf-8") == "# Şifre Çözümü\nNotlar\n"
    assert serialize_import_result(imp_res)["command"] == "import workspace"


def test_empty_workspace_export_and_import(tmp_path: Path) -> None:
    ws = tmp_path / "empty_ws"
    ws.mkdir()
    bundle = tmp_path / "empty.tar.gz"
    exp = export_workspace_bundle(ws, bundle)
    assert not exp.errors
    assert exp.files_included == ()
    imp = import_workspace_bundle(bundle, tmp_path / "empty_dest")
    assert not imp.errors
    assert imp.files_written == 0


def test_import_rejects_missing_manifest_bad_version_checksum_and_duplicates(tmp_path: Path) -> None:
    no_manifest = tmp_path / "no_manifest.tar.gz"
    _build_tar(no_manifest, {"workspace/README.md": b"hi"})
    res1 = import_workspace_bundle(no_manifest, tmp_path / "d1")
    assert any("manifest.json" in e for e in res1.errors)

    bad_ver = tmp_path / "bad_ver.tar.gz"
    _build_tar(bad_ver, {"manifest.json": json.dumps({"format_version": "9.9", "files": []}).encode("utf-8")})
    res2 = import_workspace_bundle(bad_ver, tmp_path / "d2")
    assert any("Incompatible" in e for e in res2.errors)

    bad_hash = tmp_path / "bad_hash.tar.gz"
    manifest_bad_hash = {
        "format_version": PORTABILITY_FORMAT_VERSION,
        "files": [{"arcname": "workspace/README.md", "size_bytes": 2, "sha256": "0" * 64, "kind": "documentation"}],
    }
    _build_tar(
        bad_hash,
        {
            "manifest.json": json.dumps(manifest_bad_hash).encode("utf-8"),
            "workspace/README.md": b"hi",
        },
    )
    res3 = import_workspace_bundle(bad_hash, tmp_path / "d3")
    assert any("Checksum" in e for e in res3.errors)

    dupes = tmp_path / "dupes.tar.gz"
    with tarfile.open(dupes, "w:gz") as tf:
        for _ in range(2):
            info = tarfile.TarInfo(name="manifest.json")
            data = b"{}"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    res4 = import_workspace_bundle(dupes, tmp_path / "d4")
    assert any("Duplicate" in e for e in res4.errors)


def test_import_conflict_no_overwrite_and_readonly_dest_rejected(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"event_name": "Demo"}', encoding="utf-8")
    bundle = tmp_path / "b.tar.gz"
    export_workspace_bundle(ws, bundle)

    dest = tmp_path / "existing_dest"
    dest.mkdir()
    (dest / WORKSPACE_CONFIG_FILENAME).write_text('{"event_name": "KeepMe"}', encoding="utf-8")
    res = import_workspace_bundle(bundle, dest)
    assert res.conflicts == (WORKSPACE_CONFIG_FILENAME,)
    assert res.errors
    assert (dest / WORKSPACE_CONFIG_FILENAME).read_text(encoding="utf-8") == '{"event_name": "KeepMe"}'

    ro_dest = tmp_path / "ro_dest"
    ro_dest.mkdir()
    os.chmod(ro_dest, 0o555)
    try:
        ro_res = import_workspace_bundle(bundle, ro_dest)
        assert any("not writable" in e for e in ro_res.errors)
        assert list(ro_dest.iterdir()) == []
    finally:
        os.chmod(ro_dest, 0o755)


def test_export_and_import_resource_limits(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"event_name": "Limits"}', encoding="utf-8")
    bundle = tmp_path / "b.tar.gz"

    exp_lim = export_workspace_bundle(ws, bundle, limits=PortabilityLimits(max_file_bytes=4))
    assert any("size limit" in e for e in exp_lim.errors)

    assert not export_workspace_bundle(ws, bundle).errors
    imp_lim = import_workspace_bundle(bundle, tmp_path / "d", limits=PortabilityLimits(max_archive_bytes=10))
    assert any("archive size limit" in e for e in imp_lim.errors)


def test_import_rollback_on_interruption_cleans_temp_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"event_name": "Rollback"}', encoding="utf-8")
    cdir = ws / "Web" / "chal1"
    cdir.mkdir(parents=True)
    (cdir / CHALLENGE_META_FILENAME).write_text('{"id": 1, "name": "C1"}', encoding="utf-8")
    bundle = tmp_path / "rb.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors

    dest = tmp_path / "dest_rb"
    dest.mkdir()
    real_replace = os.replace
    calls = {"n": 0}

    def _boom_on_second(src: object, dst: object) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("Simulated disk full")
        real_replace(src, dst)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", _boom_on_second)
    res = import_workspace_bundle(bundle, dest)
    assert any("rolled back" in e for e in res.errors)
    assert list(dest.iterdir()) == []


def test_import_rejects_symlink_traversal_and_undeclared_members(tmp_path: Path) -> None:
    sym_tar = tmp_path / "sym.tar.gz"
    with tarfile.open(sym_tar, "w:gz") as tf:
        info = tarfile.TarInfo(name="workspace/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)
    assert any("Unsupported or unsafe" in e for e in import_workspace_bundle(sym_tar, tmp_path / "s1").errors)

    trav_tar = tmp_path / "trav.tar.gz"
    _build_tar(trav_tar, {"../escape.txt": b"evil"})
    assert any("traversal" in e for e in import_workspace_bundle(trav_tar, tmp_path / "s2").errors)

    extra_tar = tmp_path / "extra.tar.gz"
    _build_tar(
        extra_tar,
        {
            "manifest.json": json.dumps({"format_version": PORTABILITY_FORMAT_VERSION, "files": []}).encode("utf-8"),
            "workspace/undeclared.txt": b"sneaky",
        },
    )
    assert any("undeclared" in e for e in import_workspace_bundle(extra_tar, tmp_path / "s3").errors)
