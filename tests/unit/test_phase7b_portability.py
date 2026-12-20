"""Unit tests for T7.6 positive-inclusion workspace export and validated import."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any, Dict

import pytest

from ctfshitcli.models import PortabilityLimits
from ctfshitcli.output_json import serialize_export_result, serialize_import_result
from ctfshitcli.services.portability import (
    _IMPORT_SUPPORTS_DIR_FD,
    PORTABILITY_FORMAT_VERSION,
    export_workspace_bundle,
    import_workspace_bundle,
)
from ctfshitcli.workspace_manager import CHALLENGE_META_FILENAME, WORKSPACE_CONFIG_FILENAME

requires_live_import = pytest.mark.skipif(
    not _IMPORT_SUPPORTS_DIR_FD, reason="Live bundle import requires directory descriptor support"
)


def test_portability_does_not_load_pydantic_for_the_runtime_config_limit() -> None:
    script = (
        "import sys; "
        "from ctfshitcli.services import portability; "
        "assert 'pydantic' not in sys.modules; "
        "from ctfshitcli.config_manager import MAX_WORKSPACE_CONFIG_BYTES; "
        "assert portability.MAX_WORKSPACE_CONFIG_BYTES == MAX_WORKSPACE_CONFIG_BYTES"
    )
    subprocess.run([sys.executable, "-c", script], check=True)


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
                "description": "api_key=fixture-description",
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
        assert "fixture-description" not in raw_blob
        assert "api_key=[REDACTED]" in raw_blob
        assert "user:pass@" not in raw_blob

    dest = tmp_path / "dest_ws"
    imp_dry = import_workspace_bundle(bundle, dest, dry_run=True)
    assert not imp_dry.errors
    assert not dest.exists()

    if not _IMPORT_SUPPORTS_DIR_FD:
        return

    imp_res = import_workspace_bundle(bundle, dest)
    assert not imp_res.errors
    assert imp_res.files_written == 3
    if os.name == "posix":
        assert (dest / WORKSPACE_CONFIG_FILENAME).stat().st_mode & 0o777 == 0o600
    assert (dest / "Kripto" / "Şifre-Çözümü" / "README.md").read_text(encoding="utf-8") == "# Şifre Çözümü\nNotlar\n"
    assert serialize_import_result(imp_res)["command"] == "import workspace"


def test_empty_workspace_export_and_import(tmp_path: Path) -> None:
    ws = tmp_path / "empty_ws"
    ws.mkdir()
    bundle = tmp_path / "empty.tar.gz"
    exp = export_workspace_bundle(ws, bundle)
    assert not exp.errors
    assert exp.files_included == ()
    imp = import_workspace_bundle(bundle, tmp_path / "empty_dest", dry_run=not _IMPORT_SUPPORTS_DIR_FD)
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


def test_import_conflict_no_overwrite_and_readonly_dest_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Demo"}', encoding="utf-8")
    bundle = tmp_path / "b.tar.gz"
    export_workspace_bundle(ws, bundle)

    dest = tmp_path / "existing_dest"
    dest.mkdir()
    (dest / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "KeepMe"}', encoding="utf-8")
    res = import_workspace_bundle(bundle, dest)
    assert res.conflicts == (WORKSPACE_CONFIG_FILENAME,)
    assert res.errors
    assert (dest / WORKSPACE_CONFIG_FILENAME).read_text(encoding="utf-8") == '{"ctf_name": "KeepMe"}'

    ro_dest = tmp_path / "ro_dest"
    ro_dest.mkdir()
    os.chmod(ro_dest, 0o555)
    try:
        real_access = os.access
        if real_access(ro_dest, os.W_OK | os.X_OK):
            monkeypatch.setattr(
                os,
                "access",
                lambda p, mode: False if Path(p) == ro_dest.resolve() else real_access(p, mode),
            )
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


@requires_live_import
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
    real_link = os.link
    calls = {"n": 0}

    def _boom_on_second(src: object, dst: object, **options: Any) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("Simulated disk full")
        real_link(src, dst, **options)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "link", _boom_on_second)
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


def test_bounded_documentation_reads_and_memory_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tracemalloc

    from ctfshitcli.services.portability import _read_bounded_regular_file

    ws = tmp_path / "ws_docs"
    cdir = ws / "Misc" / "doc_cases"
    cdir.mkdir(parents=True)
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"event_name": "Docs"}', encoding="utf-8")

    # Empty, exact-at-limit, one-byte-above-limit, invalid UTF-8, and 8 MiB oversized
    (cdir / "notes.md").write_bytes(b"")
    (cdir / "writeup.md").write_bytes(b"A" * 1024)
    (cdir / "solution.md").write_bytes(b"B" * 1025)
    (cdir / "README.md").write_bytes(b"\xff\xfe\xfd")

    limits = PortabilityLimits(max_file_bytes=1024, max_total_bytes=4096)
    dry = export_workspace_bundle(ws, tmp_path / "out.tar.gz", dry_run=True, limits=limits)
    assert not dry.errors
    assert not (tmp_path / "out.tar.gz").exists()
    included_names = {e.arcname for e in dry.files_included}
    assert "workspace/Misc/doc_cases/notes.md" in included_names
    assert "workspace/Misc/doc_cases/writeup.md" in included_names
    assert "workspace/Misc/doc_cases/solution.md" not in included_names
    assert "workspace/Misc/doc_cases/README.md" not in included_names
    assert any("oversized documentation" in w for w in dry.warnings)
    assert any("non-UTF-8" in w for w in dry.warnings)

    # Large 8 MiB doc rejected without full allocation
    big_ws = tmp_path / "ws_big"
    big_cdir = big_ws / "Web" / "big"
    big_cdir.mkdir(parents=True)
    big_doc = big_cdir / "README.md"
    big_doc.write_bytes(b"X" * (8 * 1024 * 1024))

    tracemalloc.start()
    try:
        big_res = export_workspace_bundle(
            big_ws,
            tmp_path / "big.tar.gz",
            dry_run=True,
            limits=PortabilityLimits(max_file_bytes=65536),
        )
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert not big_res.errors
    assert big_res.files_included == ()
    assert peak_bytes < 1024 * 1024

    if Path("/proc/self/fd").exists():
        before_fds = len(os.listdir("/proc/self/fd"))
        for _ in range(20):
            data_ov, exceeded_ov = _read_bounded_regular_file(big_doc, max_bytes=65536)
            assert exceeded_ov is True
            assert data_ov == b""
        after_fds = len(os.listdir("/proc/self/fd"))
        assert after_fds == before_fds

    # File growing during read (initial fstat <= max_bytes, stream yields > max_bytes)
    grow_file = tmp_path / "grow.md"
    grow_file.write_bytes(b"small")

    class _GrowingHandle:
        def __init__(self) -> None:
            self._calls = 0

        def __enter__(self) -> "_GrowingHandle":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, n: int) -> bytes:
            self._calls += 1
            if self._calls == 1:
                return b"A" * 64
            return b"B" * 64

    real_fdopen = os.fdopen
    monkeypatch.setattr(os, "fdopen", lambda fd, mode="r": (os.close(fd), _GrowingHandle())[1])
    data_grow, exceeded_grow = _read_bounded_regular_file(grow_file, max_bytes=100)
    monkeypatch.setattr(os, "fdopen", real_fdopen)
    assert exceeded_grow is True
    assert data_grow == b""

    # Interrupted OSError mid-stream -> skipped with warning
    class _BrokenHandle:
        def __enter__(self) -> "_BrokenHandle":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, n: int) -> bytes:
            raise OSError("Simulated read interruption")

    monkeypatch.setattr(os, "fdopen", lambda fd, mode="r": (os.close(fd), _BrokenHandle())[1])
    with pytest.raises(OSError, match="Simulated read interruption"):
        _read_bounded_regular_file(grow_file, max_bytes=100)
    monkeypatch.setattr(os, "fdopen", real_fdopen)

    # Aggregate max_total_bytes limit
    agg_ws = tmp_path / "ws_agg"
    agg_cdir = agg_ws / "Pwn" / "agg"
    agg_cdir.mkdir(parents=True)
    (agg_cdir / "README.md").write_bytes(b"A" * 600)
    (agg_cdir / "notes.md").write_bytes(b"B" * 600)
    agg_res = export_workspace_bundle(
        agg_ws,
        tmp_path / "agg.tar.gz",
        dry_run=True,
        limits=PortabilityLimits(max_file_bytes=1024, max_total_bytes=800),
    )
    assert any("total bundle byte limit" in e for e in agg_res.errors)


def test_portability_corrupt_inputs_overwrite_and_manifest_edge_cases(tmp_path: Path) -> None:
    # Corrupt .ctf_config.json -> export error
    ws_bad_cfg = tmp_path / "ws_bad_cfg"
    ws_bad_cfg.mkdir()
    (ws_bad_cfg / WORKSPACE_CONFIG_FILENAME).write_text("{bad json", encoding="utf-8")
    res_cfg = export_workspace_bundle(ws_bad_cfg, tmp_path / "bad_cfg.tar.gz")
    assert any("Failed to read" in e for e in res_cfg.errors)

    # Invalid .challenge.json skipped with warning; existing output refused without overwrite
    ws = tmp_path / "ws_warn"
    cdir = ws / "Web" / "broken"
    cdir.mkdir(parents=True)
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"event_name": "Warn"}', encoding="utf-8")
    (cdir / CHALLENGE_META_FILENAME).write_text("{broken", encoding="utf-8")
    bundle = tmp_path / "warn.tar.gz"
    res_warn = export_workspace_bundle(ws, bundle)
    assert not res_warn.errors
    assert any("Skipped invalid" in w for w in res_warn.warnings)

    refused = export_workspace_bundle(ws, bundle, overwrite=False)
    assert any("already exists" in e for e in refused.errors)
    overwritten = export_workspace_bundle(ws, bundle, overwrite=True)
    assert not overwritten.errors

    # Corrupted manifest JSON, non-dict manifest, missing archive member
    corrupt_m = tmp_path / "corrupt_m.tar.gz"
    _build_tar(corrupt_m, {"manifest.json": b"{not json"})
    assert any("Corrupted manifest.json" in e for e in import_workspace_bundle(corrupt_m, tmp_path / "c1").errors)

    arr_m = tmp_path / "arr_m.tar.gz"
    _build_tar(arr_m, {"manifest.json": b"[]"})
    assert any("expected JSON object" in e for e in import_workspace_bundle(arr_m, tmp_path / "c2").errors)

    miss_m = tmp_path / "miss_m.tar.gz"
    _build_tar(
        miss_m,
        {
            "manifest.json": json.dumps(
                {
                    "format_version": PORTABILITY_FORMAT_VERSION,
                    "files": [{"arcname": "workspace/missing.md", "size_bytes": 1, "sha256": "a" * 64, "kind": "documentation"}],
                }
            ).encode("utf-8")
        },
    )
    assert any("missing from archive" in e for e in import_workspace_bundle(miss_m, tmp_path / "c3").errors)


def test_portability_ctf_name_doc_secret_redaction_and_truncated_gzip(tmp_path: Path) -> None:
    ws = tmp_path / "ws_priv"
    cdir = ws / "Crypto" / "c1"
    cdir.mkdir(parents=True)
    (ws / WORKSPACE_CONFIG_FILENAME).write_text(
        json.dumps({"ctf_name": "MyEvent2026", "ctf_token": "tok_cfg_9999"}), encoding="utf-8"
    )
    (ws / ".env").write_text("API_SECRET=env_secret_8888 # local fixture\n", encoding="utf-8")
    (cdir / CHALLENGE_META_FILENAME).write_text(
        json.dumps({"id": 1, "name": "C1", "flag": "CTF{known_chal_flag_777}"}), encoding="utf-8"
    )
    (cdir / "writeup.md").write_text(
        "Flag was CTF{known_chal_flag_777}, token tok_cfg_9999, env env_secret_8888.\n",
        encoding="utf-8",
    )
    bundle = tmp_path / "priv.tar.gz"
    exp = export_workspace_bundle(ws, bundle)
    assert not exp.errors
    assert any("Inspect included metadata and Markdown before sharing" in w for w in exp.warnings)

    dest = tmp_path / "dest_rel"
    if _IMPORT_SUPPORTS_DIR_FD:
        imp = import_workspace_bundle(bundle, dest)
        assert not imp.errors
        cfg_restored = json.loads((dest / WORKSPACE_CONFIG_FILENAME).read_text(encoding="utf-8"))
        assert cfg_restored["ctf_name"] == "MyEvent2026"
        wu = (dest / "Crypto" / "c1" / "writeup.md").read_text(encoding="utf-8")
    else:
        with tarfile.open(bundle, "r:gz") as archive:
            extracted = archive.extractfile("workspace/Crypto/c1/writeup.md")
            assert extracted is not None
            wu = extracted.read().decode("utf-8")
    assert "CTF{known_chal_flag_777}" not in wu
    assert "tok_cfg_9999" not in wu
    assert "env_secret_8888" not in wu

    # Truncated gzip archive -> structured invalid-bundle error (catches EOFError)
    raw_gz = bundle.read_bytes()
    trunc = tmp_path / "trunc.tar.gz"
    trunc.write_bytes(raw_gz[: max(10, len(raw_gz) // 2)])
    res_trunc = import_workspace_bundle(trunc, tmp_path / "d_trunc")
    assert res_trunc.errors
    trunc.write_bytes(raw_gz[:-8])
    assert import_workspace_bundle(trunc, tmp_path / "d_trunc", dry_run=True).errors


def test_portability_tar_metadata_budget_manifest_budget_and_relative_dest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws_rel"
    cdir = ws / "Web" / "x"
    cdir.mkdir(parents=True)
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Rel"}', encoding="utf-8")
    (cdir / CHALLENGE_META_FILENAME).write_text('{"id": 1, "name": "X"}', encoding="utf-8")
    bundle = tmp_path / "rel.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors

    # Relative destination path round-trip (M7)
    monkeypatch.chdir(tmp_path)
    rel_imp = import_workspace_bundle(bundle, Path("restored"), dry_run=not _IMPORT_SUPPORTS_DIR_FD)
    assert not rel_imp.errors
    assert rel_imp.destination_root == tmp_path / "restored"
    assert (tmp_path / "restored" / WORKSPACE_CONFIG_FILENAME).exists() == _IMPORT_SUPPORTS_DIR_FD

    # Metadata entry limit (M6)
    res_meta_lim = import_workspace_bundle(
        bundle, tmp_path / "d_lim", limits=PortabilityLimits(max_tar_entries=1)
    )
    assert any("tar entry metadata limit" in e for e in res_meta_lim.errors)

    # Symlink dir inside destination causing collision (m19)
    sym_dest = tmp_path / "sym_dest"
    sym_dest.mkdir()
    (sym_dest / "real_dir").mkdir()
    (sym_dest / "alias_dir").symlink_to(sym_dest / "real_dir")
    col_tar = tmp_path / "col.tar.gz"
    f1 = b"one"
    f2 = b"two"
    m_col = {
        "format_version": PORTABILITY_FORMAT_VERSION,
        "files": [
            {"arcname": "workspace/real_dir/README.md", "size_bytes": len(f1), "sha256": hashlib.sha256(f1).hexdigest(), "kind": "documentation"},
            {"arcname": "workspace/alias_dir/README.md", "size_bytes": len(f2), "sha256": hashlib.sha256(f2).hexdigest(), "kind": "documentation"},
        ],
    }
    _build_tar(
        col_tar,
        {
            "manifest.json": json.dumps(m_col).encode("utf-8"),
            "workspace/real_dir/README.md": f1,
            "workspace/alias_dir/README.md": f2,
        },
    )
    col_res = import_workspace_bundle(col_tar, sym_dest)
    assert any("symlink directory" in e or "resolve to the same" in e for e in col_res.errors)


def test_portability_no_replace_and_incomplete_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability as port_mod

    ws = tmp_path / "ws_rb2"
    cdir = ws / "Web" / "a"
    cdir.mkdir(parents=True)
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "RB"}', encoding="utf-8")
    (cdir / CHALLENGE_META_FILENAME).write_text('{"id": 1, "name": "A"}', encoding="utf-8")
    bundle = tmp_path / "rb2.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors

    existing_out = tmp_path / "race.tar.gz"
    publish_no_replace = port_mod._publish_file_no_replace

    def publish_with_competitor(src: Path, dst: Path, **kwargs: int | None) -> None:
        existing_out.write_bytes(b"KEEP_ORIGINAL")
        publish_no_replace(src, dst, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(port_mod, "_publish_file_no_replace", publish_with_competitor)
        assert export_workspace_bundle(ws, existing_out).errors
    assert existing_out.read_bytes() == b"KEEP_ORIGINAL"

    if not _IMPORT_SUPPORTS_DIR_FD:
        return

    # Incomplete rollback reporting when unlink fails during error cleanup (M9)
    dest = tmp_path / "dest_inc"
    dest.mkdir()
    real_pub = port_mod._publish_file_no_replace
    calls = {"n": 0}

    def _fail_second(src: Path, dst: Path, **options: Any) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("Simulated publish failure")
        real_pub(src, dst, **options)

    real_unlink = os.unlink

    def _fail_unlink(path: str, *, dir_fd: int | None = None) -> None:
        if path == CHALLENGE_META_FILENAME:
            raise OSError("Cannot unlink")
        real_unlink(path, dir_fd=dir_fd)

    monkeypatch.setattr(port_mod, "_publish_file_no_replace", _fail_second)
    monkeypatch.setattr(os, "unlink", _fail_unlink)
    res = import_workspace_bundle(bundle, dest)
    assert res.files_written == 1
    assert any("rollback incomplete" in e for e in res.errors)


def test_workspace_import_counts_pax_extension_records(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    doc = ws / ("a" * 120) / "README.md"
    doc.parent.mkdir(parents=True)
    doc.write_text("Synthetic notes", encoding="utf-8")
    bundle = tmp_path / "phase7.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors

    dest = tmp_path / "restore"
    limits = PortabilityLimits(max_tar_entries=2)
    forecast = export_workspace_bundle(ws, tmp_path / "forecast.tar.gz", dry_run=True, limits=limits)
    assert "tar entry metadata limit" in forecast.errors[0]
    limited = import_workspace_bundle(bundle, dest, dry_run=True, limits=limits)
    assert "tar entry metadata limit" in limited.errors[0]
    assert not dest.exists()
    assert not import_workspace_bundle(bundle, dest, dry_run=True).errors


@pytest.mark.parametrize(
    "operation",
    ["allocate_export", *(pytest.param(op, marks=requires_live_import) for op in ("allocate_import", "link", "cleanup", "unlink_stage"))],
)
def test_portability_filesystem_failure_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    from ctfshitcli.services import portability

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Synthetic"}', encoding="utf-8")
    bundle = tmp_path / "archive.tar.gz"
    dest = tmp_path / "nested" / "restore"

    def deny(*args: object, **kwargs: object) -> None:
        raise PermissionError("Injected filesystem failure")

    if operation == "allocate_export":
        monkeypatch.setattr(portability.tempfile, "mkstemp", deny)
        monkeypatch.setattr(portability, "open_private_temp_file_at_fd", deny)
        assert export_workspace_bundle(ws, bundle).errors
        assert not bundle.exists()
        return

    assert not export_workspace_bundle(ws, bundle).errors
    if operation == "allocate_import":
        real_mkdir = os.mkdir

        def fail_staging_allocation(path: str, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
            if path.startswith(".ctf_import_tmp_"):
                deny()
            real_mkdir(path, mode, dir_fd=dir_fd)

        monkeypatch.setattr(os, "mkdir", fail_staging_allocation)
    elif operation == "unlink_stage":
        real_unlink = os.unlink
        failed = False

        def fail_staged_file(path: str, *, dir_fd: int | None = None) -> None:
            nonlocal failed
            if path.endswith(".payload") and not failed:
                failed = True
                raise PermissionError("Injected staging link cleanup failure")
            real_unlink(path, dir_fd=dir_fd)

        monkeypatch.setattr(os, "unlink", fail_staged_file)
    else:
        monkeypatch.setattr(os, "link", deny)
        if operation == "cleanup":
            monkeypatch.setattr(portability, "_remove_import_staging_directory", deny)
    result = import_workspace_bundle(bundle, dest)
    assert result.errors
    assert result.files_written == 0
    assert not (dest / WORKSPACE_CONFIG_FILENAME).exists()
    if operation == "cleanup":
        assert "rollback incomplete" in result.errors[0]
        assert list(dest.glob(".ctf_import_tmp_*"))
    else:
        assert not dest.parent.exists()


def test_import_refuses_existing_dangling_leaf(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Synthetic"}', encoding="utf-8")
    bundle = tmp_path / "archive.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors

    dest = tmp_path / "restore"
    dest.mkdir()
    absent = dest / "absent"
    leaf = dest / WORKSPACE_CONFIG_FILENAME
    leaf.symlink_to(absent)

    result = import_workspace_bundle(bundle, dest, dry_run=True)
    assert result.conflicts == (WORKSPACE_CONFIG_FILENAME,)
    assert leaf.is_symlink() and not absent.exists()


def test_import_preview_rejects_existing_non_directory(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    bundle = tmp_path / "archive.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors
    dest = tmp_path / "ordinary-file"
    dest.write_bytes(b"preserve this fixture")

    for dry_run in (True, False):
        result = import_workspace_bundle(bundle, dest, dry_run=dry_run)
        assert "not a directory" in result.errors[0]
        assert dest.read_bytes() == b"preserve this fixture"


@pytest.mark.parametrize("directory", ["literal\\backslash", os.fsdecode(b"invalid-\xff")])
def test_export_returns_structured_error_for_unsupported_names(tmp_path: Path, directory: str) -> None:
    if os.name != "posix":
        pytest.skip("POSIX filename fixture")
    ws = tmp_path / "ws"
    doc = ws / directory / "README.md"
    doc.parent.mkdir(parents=True)
    doc.write_text("fixture", encoding="utf-8")
    output = tmp_path / "bundle.tar.gz"

    for dry_run in (True, False):
        result = export_workspace_bundle(ws, output, dry_run=dry_run)
        assert "Unsupported workspace bundle path" in result.errors[0]
        assert not output.exists()


def test_export_reports_unusable_bundle_if_staging_link_remains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability

    ws = tmp_path / "workspace"
    ws.mkdir()
    bundle = tmp_path / "bundle.tar.gz"
    dir_fd_supported = portability.supports_dir_fd()
    real_unlink = os.unlink

    def fail_staging_unlink(path: Path, *, dir_fd: int | None = None) -> None:
        if Path(path).name.startswith(".ctf_bundle_"):
            raise PermissionError("Injected staging link cleanup failure")
        real_unlink(path, dir_fd=dir_fd)

    with monkeypatch.context() as patch:
        patch.setattr(portability, "supports_dir_fd", lambda: dir_fd_supported)
        patch.setattr(os, "unlink", fail_staging_unlink)
        result = export_workspace_bundle(ws, bundle)
        staging_file, = tmp_path.glob(".ctf_bundle_*")
        assert "Export left linked files" in result.errors[0]
        assert str(staging_file) in result.errors[0]
        assert bundle.samefile(staging_file)

    staging_file.unlink()
    assert not import_workspace_bundle(bundle, tmp_path / "restore", dry_run=True).errors


@requires_live_import
@pytest.mark.parametrize("overwrite", [False, True])
def test_export_aborts_if_destination_directory_moves_after_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, overwrite: bool
) -> None:
    from ctfshitcli.services import portability

    ws = tmp_path / "workspace"
    ws.mkdir()
    parent = tmp_path / "parent"
    parent.mkdir()
    original = tmp_path / "original"
    output = parent / "bundle.tar.gz"
    previous = None
    if overwrite:
        assert not export_workspace_bundle(ws, output).errors
        previous = output.read_bytes()
    open_temp = portability.open_private_temp_file_at_fd

    def move_destination(directory: int, **kwargs: str) -> tuple[int, str]:
        result = open_temp(directory, **kwargs)
        parent.rename(original)
        parent.mkdir()
        return result

    monkeypatch.setattr(portability, "open_private_temp_file_at_fd", move_destination)
    result = export_workspace_bundle(ws, output, overwrite=overwrite)

    assert "Output parent directory changed" in result.errors[0]
    assert list(parent.iterdir()) == []
    assert list(original.glob(".ctf_bundle_*")) == []
    if previous is not None:
        assert (original / output.name).read_bytes() == previous
    else:
        assert list(original.iterdir()) == []


@requires_live_import
@pytest.mark.parametrize("overwrite", [False, True])
def test_export_reports_if_destination_moves_during_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, overwrite: bool
) -> None:
    from ctfshitcli.services import portability

    ws = tmp_path / "workspace"
    ws.mkdir()
    parent = tmp_path / "parent"
    parent.mkdir()
    original = tmp_path / "original"
    output = parent / "bundle.tar.gz"
    if overwrite:
        assert not export_workspace_bundle(ws, output).errors
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"event_name":"Updated event"}', encoding="utf-8")
    publish = os.replace if overwrite else portability._publish_file_no_replace

    def move_destination(src: Path, dst: Path, **kwargs: int | None) -> None:
        parent.rename(original)
        parent.mkdir()
        publish(src, dst, **kwargs)

    owner, method = (os, "replace") if overwrite else (portability, "_publish_file_no_replace")
    monkeypatch.setattr(owner, method, move_destination)
    result = export_workspace_bundle(ws, output, overwrite=overwrite)

    assert "Bundle was published, but its output directory moved" in result.errors[0]
    assert not list(parent.iterdir())
    published = original / output.name
    assert published.stat().st_mode & 0o777 == 0o600
    assert list(original.iterdir()) == [published]
    with tarfile.open(published) as bundle:
        member = bundle.extractfile(f"workspace/{WORKSPACE_CONFIG_FILENAME}")
        assert member is not None
        assert json.load(member) == {"event_name": "Updated event", "discord_include_flag": False}


@pytest.mark.parametrize("name", [
    WORKSPACE_CONFIG_FILENAME, ".env.local", "alternate.ENV", "README.md", "ctf_cache.db",
    "README.md.", ".env .", ".ctf_config.json. ",
])
def test_export_does_not_overwrite_workspace_data(tmp_path: Path, name: str) -> None:
    output = tmp_path / name
    original = b'{"event_name":"Synthetic"}\n'
    output.write_bytes(original)

    for dry_run in (True, False):
        result = export_workspace_bundle(tmp_path, output, overwrite=True, dry_run=dry_run)
        assert result.dry_run is dry_run
        assert "protected workspace file" in result.errors[0]
        assert output.read_bytes() == original


def test_export_preserves_non_archive_destination_with_overwrite(tmp_path: Path) -> None:
    source = tmp_path / "workspace"
    source.mkdir()
    output = tmp_path / "custom-settings"
    original = b"CTF_URL=https://example.invalid\nCTF_TOKEN=synthetic_fixture\n"
    output.write_bytes(original)

    for dry_run in (True, False):
        result = export_workspace_bundle(source, output, overwrite=True, dry_run=dry_run)
        assert result.dry_run is dry_run
        assert any("Overwrite requires" in error for error in result.errors)
        assert output.read_bytes() == original


def test_export_preserves_configured_profiles_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ctfshitcli.services.profiles import add_profile, get_default_profiles_path

    source = tmp_path / "workspace"
    source.mkdir()
    (source / WORKSPACE_CONFIG_FILENAME).write_text(
        '{"ctf_url":"https://example.invalid"}', encoding="utf-8"
    )
    config_dir = tmp_path / "config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_dir))
    add_profile("fixture", source)
    registry = get_default_profiles_path()
    original = registry.read_bytes()

    for dry_run in (True, False):
        result = export_workspace_bundle(source, registry, overwrite=True, dry_run=dry_run)
        assert result.dry_run is dry_run
        assert any("protected profiles registry" in error for error in result.errors)
        assert registry.read_bytes() == original


def test_export_preview_checks_existing_output_and_parent_without_writes(tmp_path: Path) -> None:
    source = tmp_path / "workspace"
    source.mkdir()
    existing = tmp_path / "existing.tar.gz"
    existing.write_bytes(b"Existing fixture")
    missing_parent = tmp_path / "missing"
    original_entries = set(tmp_path.iterdir())
    for output, diagnostic in (
        (existing, "already exists"), (missing_parent / "new.tar.gz", "parent directory does not exist"),
    ):
        preview = export_workspace_bundle(source, output, dry_run=True)
        live = export_workspace_bundle(source, output)
        assert preview.errors == live.errors
        assert diagnostic in preview.errors[0]
    assert existing.read_bytes() == b"Existing fixture"
    assert set(tmp_path.iterdir()) == original_entries


def test_export_without_directory_descriptors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ctfshitcli.services import portability

    ws = tmp_path / "workspace"
    ws.mkdir()
    output = tmp_path / "bundle.tar.gz"
    monkeypatch.setattr(portability, "supports_dir_fd", lambda: False)

    assert not export_workspace_bundle(ws, output).errors
    previous = output.read_bytes()
    assert export_workspace_bundle(ws, output).errors
    assert output.read_bytes() == previous
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"event_name":"Updated event"}', encoding="utf-8")
    assert not export_workspace_bundle(ws, output, overwrite=True).errors
    with tarfile.open(output) as bundle:
        member = bundle.extractfile(f"workspace/{WORKSPACE_CONFIG_FILENAME}")
        assert member is not None
        assert json.load(member) == {"event_name": "Updated event", "discord_include_flag": False}
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o600
    assert not list(tmp_path.glob(".ctf_bundle_*"))


@pytest.mark.parametrize("problem", ["value_error", "ancestor_loop", "existing_parent_file", "planned_parent_file"])
def test_import_previews_validate_manifest_and_parent_paths(tmp_path: Path, problem: str) -> None:
    dest = tmp_path / "restore"
    payloads = {"workspace/Web/README.md": b"notes"}
    if problem == "planned_parent_file":
        payloads["workspace/Web/README.md/notes.md"] = b"nested"
    if problem == "existing_parent_file":
        dest.mkdir()
        (dest / "Web").write_bytes(b"preserve file")
    if problem == "ancestor_loop":
        loop = tmp_path / "loop"
        loop.symlink_to(loop)
        dest = loop / "restore"
    manifest = {
        "format_version": PORTABILITY_FORMAT_VERSION,
        "files": [
            {"arcname": path, "size_bytes": len(content), "sha256": hashlib.sha256(content).hexdigest(),
             "kind": "documentation"}
            for path, content in payloads.items()
        ],
    }
    payloads["manifest.json"] = (
        b'{"format_version":"1.0","files":' + b"9" * 5000 + b"}"
        if problem == "value_error"
        else json.dumps(manifest).encode()
    )
    bundle = tmp_path / "bundle.tar.gz"
    _build_tar(bundle, payloads)

    for dry_run in (True, False):
        result = import_workspace_bundle(bundle, dest, dry_run=dry_run)
        assert result.errors and result.files_written == 0
    if problem == "existing_parent_file":
        assert (dest / "Web").read_bytes() == b"preserve file"
    else:
        assert not dest.exists()


@requires_live_import
def test_import_rolls_back_if_interrupted_right_after_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Synthetic"}', encoding="utf-8")
    output = tmp_path / "bundle.tar.gz"
    assert not export_workspace_bundle(ws, output).errors

    real_publish = portability._publish_file_no_replace

    def interrupt_after_publish(src: Path, dst: Path, **options: Any) -> None:
        real_publish(src, dst, **options)
        raise KeyboardInterrupt

    monkeypatch.setattr(portability, "_publish_file_no_replace", interrupt_after_publish)
    dest = tmp_path / "dest"
    with pytest.raises(KeyboardInterrupt):
        import_workspace_bundle(output, dest)
    assert not dest.exists()


@pytest.mark.parametrize(
    ("filename", "kind", "payload", "expected"),
    [
        (WORKSPACE_CONFIG_FILENAME, "config", {"ctf_name": "Synthetic", "poll_interval": 15}, "outside the portable format"),
        (
            WORKSPACE_CONFIG_FILENAME, "config", {"ctf_name": "Synthetic", "discord_include_flag": True},
            "outside the portable format",
        ),
        (
            WORKSPACE_CONFIG_FILENAME, "config", {"ctf_url": "https://fixture.example.invalid", "ctf_name": 42},
            "CTF name must be a string",
        ),
        (WORKSPACE_CONFIG_FILENAME, "config", {"ctf_url": 123}, "CTF URL"),
        (WORKSPACE_CONFIG_FILENAME, "config", {"ctf_url": "not-an-event-url"}, "CTF URL"),
        (
            f"Web/test/{CHALLENGE_META_FILENAME}", "challenge_meta", {"id": 1, "secret": "fixture"},
            "outside the portable format",
        ),
    ],
)
def test_import_rejects_metadata_outside_the_portable_format(
    tmp_path: Path, filename: str, kind: str, payload: dict[str, Any], expected: str,
) -> None:
    name = f"workspace/{filename}"
    body = json.dumps(payload).encode("utf-8")
    manifest = {
        "format_version": PORTABILITY_FORMAT_VERSION,
        "files": [{"arcname": name, "size_bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "kind": kind}],
    }
    bundle = tmp_path / "bundle.tar.gz"
    _build_tar(bundle, {"manifest.json": json.dumps(manifest).encode("utf-8"), name: body})

    dest = tmp_path / "restored"
    for dry_run in (True, False):
        result = import_workspace_bundle(bundle, dest, dry_run=dry_run)
        assert any(expected in error for error in result.errors)
        assert not dest.exists()


@requires_live_import
def test_import_aborts_when_a_planned_parent_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability

    ws = tmp_path / "ws"
    doc = ws / "Web" / "notes.md"
    doc.parent.mkdir(parents=True)
    doc.write_text("fixture", encoding="utf-8")
    bundle = tmp_path / "bundle.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors
    dest = tmp_path / "dest"
    parent = dest / "Web"
    parent.mkdir(parents=True)
    original = dest / "archived"
    write_file = portability._write_import_file

    def write_after_rename(directory: int, name: str, data: bytes, *, mode: int = 0o600) -> os.stat_result:
        if name == "recovery.json":
            parent.rename(original)
            parent.mkdir()
        return write_file(directory, name, data, mode=mode)

    monkeypatch.setattr(portability, "_write_import_file", write_after_rename)
    result = import_workspace_bundle(bundle, dest)
    assert any("directory changed since planning" in error for error in result.errors)
    assert not (parent / "notes.md").exists()
    assert not (original / "notes.md").exists()


@requires_live_import
def test_import_preserves_recovery_information_after_process_exit(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "Web").mkdir(parents=True)
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Demo"}', encoding="utf-8")
    (ws / "Web" / "notes.md").write_text("fixture", encoding="utf-8")
    bundle = tmp_path / "bundle.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors

    script = """
import os
import sys
from pathlib import Path
from ctfshitcli.services import portability
publish = portability._publish_file_no_replace
def stop_after_publish(*args, **kwargs):
    publish(*args, **kwargs)
    os._exit(77)
portability._publish_file_no_replace = stop_after_publish
portability.import_workspace_bundle(Path(sys.argv[1]), Path(sys.argv[2]))
"""
    dest = tmp_path / "dest"
    subprocess_env = dict(os.environ, PYTHONPATH=os.fspath(Path(__file__).resolve().parents[2] / "src"))
    proc = subprocess.run([sys.executable, "-c", script, str(bundle), str(dest)], env=subprocess_env, check=False)
    assert proc.returncode == 77
    staging, = dest.glob(".ctf_import_tmp_*")
    recovery = json.loads((staging / "recovery.json").read_text(encoding="utf-8"))
    output = dest / "Web" / "notes.md"
    record = next(entry for entry in recovery["files"] if entry["path"] == "Web/notes.md")
    assert record["inode"] == output.stat().st_ino
    assert record["sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    assert not (dest / WORKSPACE_CONFIG_FILENAME).exists()

    for dry_run in (True, False):
        retry = import_workspace_bundle(bundle, dest, dry_run=dry_run)
        assert any(str(staging) in error and "left staging data" in error for error in retry.errors)
    assert not import_workspace_bundle(bundle, tmp_path / "fresh").errors


def test_import_preview_remains_available_without_directory_descriptors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Demo"}', encoding="utf-8")
    bundle = tmp_path / "bundle.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors

    monkeypatch.setattr(portability, "_IMPORT_SUPPORTS_DIR_FD", False)
    dest = tmp_path / "dest"
    preview = import_workspace_bundle(bundle, dest, dry_run=True)
    assert len(preview.files_planned) == 1 and not preview.errors
    result = import_workspace_bundle(bundle, dest)
    assert any("descriptor-relative" in error for error in result.errors)
    assert not dest.exists()


@requires_live_import
@pytest.mark.skipif(not (hasattr(os, "O_SEARCH") or hasattr(os, "O_PATH")), reason="No search-only directory handles")
def test_import_traverses_search_only_ancestors(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Demo"}', encoding="utf-8")
    bundle = tmp_path / "bundle.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors
    ancestor = tmp_path / "search-only"
    dest = ancestor / "dest"
    dest.mkdir(parents=True)
    original = ancestor.stat().st_mode & 0o777
    ancestor.chmod(0o111)
    try:
        result = import_workspace_bundle(bundle, dest)
        assert not result.errors
        assert result.files_written == 1
    finally:
        ancestor.chmod(original)


@requires_live_import
@pytest.mark.parametrize("allocation", ["destination", "staging"])
def test_import_reports_allocation_with_unavailable_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allocation: str
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    bundle = tmp_path / "bundle.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors
    dest = tmp_path / "dest"
    if allocation == "staging":
        dest.mkdir()

    real_stat = os.stat

    def stat_after_mkdir(path: Any, *, dir_fd: int | None = None, follow_symlinks: bool = True) -> os.stat_result:
        name = str(path)
        if dir_fd is not None and (
            (allocation == "destination" and name == dest.name)
            or (allocation == "staging" and name.startswith(".ctf_import_tmp_"))
        ):
            raise OSError("Injected directory identity failure")
        return real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(os, "stat", stat_after_mkdir)
    result = import_workspace_bundle(bundle, dest)
    assert any("rollback incomplete" in error for error in result.errors)
    assert dest.is_dir()
    if allocation == "staging":
        assert list(dest.glob(".ctf_import_tmp_*"))


@requires_live_import
def test_import_distinguishes_staging_cleanup_from_sync_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Demo"}', encoding="utf-8")
    bundle = tmp_path / "bundle.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors
    dest = tmp_path / "dest"
    dest.mkdir()

    def deny_publish(*args: Any, **options: Any) -> None:
        raise OSError("Injected publication failure")

    def sync_directory(directory_fd: int) -> None:
        if not list(dest.glob(".ctf_import_tmp_*")):
            raise OSError("Injected cleanup sync failure")

    monkeypatch.setattr(portability, "_publish_file_no_replace", deny_publish)
    monkeypatch.setattr(portability, "_sync_import_directory", sync_directory)
    result = import_workspace_bundle(bundle, dest)
    assert any("rolled back cleanly" in error for error in result.errors)
    assert any("Could not sync import directory" in warning for warning in result.warnings)
    assert not list(dest.iterdir())


@requires_live_import
@pytest.mark.parametrize("include_config", [False, True])
def test_import_verifies_publication_and_rolls_back_in_the_original_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, include_config: bool
) -> None:
    from ctfshitcli.services import portability

    ws = tmp_path / "ws"
    source = ws / "Web" / "notes.md"
    source.parent.mkdir(parents=True)
    source.write_text("fixture", encoding="utf-8")
    if include_config:
        (ws / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Demo"}', encoding="utf-8")
    bundle = tmp_path / "bundle.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors

    dest = tmp_path / "dest"
    parent = dest / "Web"
    parent.mkdir(parents=True)
    archived = dest / "Archived"
    link_file = portability._publish_file_no_replace

    def publish_after_rename(src: Path, dst: Path, **options: Any) -> None:
        if dst.name == "notes.md":
            parent.rename(archived)
            parent.mkdir()
        link_file(src, dst, **options)

    monkeypatch.setattr(portability, "_publish_file_no_replace", publish_after_rename)
    result = import_workspace_bundle(bundle, dest)
    assert any("directory changed since planning" in error for error in result.errors)
    assert result.files_written == 0
    assert not (archived / "notes.md").exists()
    assert not (parent / "notes.md").exists()
    assert not (dest / WORKSPACE_CONFIG_FILENAME).exists()


def test_export_stops_at_nested_workspace_boundaries(tmp_path: Path) -> None:
    parent = tmp_path / "workspace"
    parent.mkdir()
    (parent / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Parent"}', encoding="utf-8")
    outer = parent / "Web" / "outer"
    outer.mkdir(parents=True)
    (outer / "notes.md").write_text("Shared fixture", encoding="utf-8")
    nested = parent / "other-event"
    inner = nested / "Web" / "inner"
    inner.mkdir(parents=True)
    (nested / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name": "Another event"}', encoding="utf-8")
    (inner / CHALLENGE_META_FILENAME).write_text('{"id": 2, "name": "Private challenge"}', encoding="utf-8")
    (inner / "notes.md").write_text("Private fixture", encoding="utf-8")

    bundle = tmp_path / "bundle.tar.gz"
    for dry_run in (True, False):
        result = export_workspace_bundle(parent, bundle, dry_run=dry_run)
        assert not result.errors
        assert {entry.arcname for entry in result.files_included} == {
            f"workspace/{WORKSPACE_CONFIG_FILENAME}", "workspace/Web/outer/notes.md"
        }
    with tarfile.open(bundle, "r:gz") as archive:
        assert not any("other-event" in name for name in archive.getnames())


def test_import_recovers_a_legacy_redacted_event_url(tmp_path: Path) -> None:
    path = f"workspace/{WORKSPACE_CONFIG_FILENAME}"
    body = b'{"ctf_url":"https://[REDACTED]@example.org","event_name":"Legacy"}'
    manifest = {
        "format_version": PORTABILITY_FORMAT_VERSION,
        "files": [{"arcname": path, "size_bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                   "kind": "config"}],
    }
    bundle = tmp_path / "bundle.tar.gz"
    _build_tar(bundle, {"manifest.json": json.dumps(manifest).encode("utf-8"), path: body})

    dest = tmp_path / "restored"
    assert not import_workspace_bundle(bundle, dest, dry_run=True).errors
    if _IMPORT_SUPPORTS_DIR_FD:
        result = import_workspace_bundle(bundle, dest)
        assert not result.errors
        config = json.loads((dest / WORKSPACE_CONFIG_FILENAME).read_text(encoding="utf-8"))
        assert config["ctf_url"] == "https://example.org"


@requires_live_import
def test_import_aborts_before_publication_when_descriptor_budget_is_too_low(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    for index in range(40):
        category = ws / f"category-{index}"
        category.mkdir(parents=True)
        (category / "notes.md").write_text("fixture", encoding="utf-8")
    bundle = tmp_path / "bundle.tar.gz"
    assert not export_workspace_bundle(ws, bundle).errors

    script = """
import resource
import sys
from pathlib import Path
from ctfshitcli.services import portability
resource.setrlimit(resource.RLIMIT_NOFILE, (24, 24))
def unexpected_publish(*args, **kwargs):
    raise AssertionError("Descriptor preflight did not prevent publication")
portability._publish_file_no_replace = unexpected_publish
result = portability.import_workspace_bundle(Path(sys.argv[1]), Path(sys.argv[2]))
assert any("Insufficient file descriptors" in error for error in result.errors), result
assert result.files_written == 0
assert not Path(sys.argv[2]).exists()
"""
    subprocess_env = dict(os.environ, PYTHONPATH=os.fspath(Path(__file__).resolve().parents[2] / "src"))
    proc = subprocess.run(
        [sys.executable, "-c", script, str(bundle), str(tmp_path / "dest")],
        env=subprocess_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_export_redacts_known_secrets_in_all_metadata(tmp_path: Path) -> None:
    workspace = tmp_path / "source"
    first = workspace / "Web" / "First"
    second = workspace / "Web" / "Second"
    first.mkdir(parents=True)
    second.mkdir()
    known_flag = "synthetic-flag-value"
    env_pass = "synthetic-env-value"
    opaque = "synthetic-opaque-value"
    (workspace / ".env").write_text(f"PASSWORD={env_pass}\n", encoding="utf-8")
    (workspace / WORKSPACE_CONFIG_FILENAME).write_text(
        json.dumps({"event_name": f"Title {known_flag}"}), encoding="utf-8"
    )
    (first / CHALLENGE_META_FILENAME).write_text(
        json.dumps({"description": f"Borrowed {known_flag}", "tags": [f"Env {env_pass}", 1]}),
        encoding="utf-8",
    )
    (second / CHALLENGE_META_FILENAME).write_text(
        json.dumps({"flag": known_flag, "description": f"Saved {known_flag}. Authorization: Bearer\n{opaque}"}),
        encoding="utf-8",
    )
    (first / "notes.md").write_text(
        f"Saved answer: {known_flag[:5]}\b{known_flag[5:]}.\n", encoding="utf-8"
    )
    bundle = tmp_path / "share.tar.gz"
    result = export_workspace_bundle(workspace, bundle)
    assert not result.errors
    assert any("Inspect included metadata and Markdown" in warning for warning in result.warnings)

    with tarfile.open(bundle) as archive:
        for entry in result.files_included:
            member = archive.extractfile(entry.arcname)
            assert member is not None
            data = member.read()
            assert all(secret.encode() not in data for secret in (known_flag, env_pass, opaque))
            assert b"[REDACTED]" in data
    assert not import_workspace_bundle(bundle, tmp_path / "restore", dry_run=True).errors


@pytest.mark.parametrize("filename", [WORKSPACE_CONFIG_FILENAME, f"Web/{CHALLENGE_META_FILENAME}"])
def test_export_checks_metadata_link_count_during_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filename: str
) -> None:
    from ctfshitcli.services import portability

    workspace = tmp_path / "source"
    metadata = workspace / filename
    metadata.parent.mkdir(parents=True)
    metadata.write_text('{"event_name":"Synthetic"}', encoding="utf-8")
    read_json = portability._read_export_json

    def add_link_before_read(target: Path, *args: Any, **kwargs: Any) -> Any:
        assert target == metadata
        os.link(target, tmp_path / "other-link")
        return read_json(target, *args, **kwargs)

    monkeypatch.setattr(portability, "_read_export_json", add_link_before_read)
    result = export_workspace_bundle(workspace, tmp_path / "share.tar.gz")

    assert any("hardlinked file" in message for message in result.errors + result.warnings)
    assert result.files_included == ()


def test_export_uses_validated_event_origin_and_preserves_privacy_opt_out(tmp_path: Path) -> None:
    workspace = tmp_path / "source"
    workspace.mkdir()
    (workspace / WORKSPACE_CONFIG_FILENAME).write_text(
        json.dumps({
            "ctf_url": "https://user:fixture@discord.com/api/webhooks/1234/fixture",
            "event_name": "Synthetic",
            "discord_include_flag": False,
            "discord_webhook_url": "https://discord.com/api/webhooks/1234/fixture",
        }),
        encoding="utf-8",
    )
    bundle = tmp_path / "share.tar.gz"
    result = export_workspace_bundle(workspace, bundle)
    assert not result.errors
    with tarfile.open(bundle) as archive:
        member = archive.extractfile(f"workspace/{WORKSPACE_CONFIG_FILENAME}")
        assert member is not None
        expected = {"ctf_url": "https://discord.com", "discord_include_flag": False, "event_name": "Synthetic"}
        assert json.load(member) == expected

    restore = tmp_path / "restore"
    assert not import_workspace_bundle(bundle, restore, dry_run=True).errors
    if _IMPORT_SUPPORTS_DIR_FD:
        assert not import_workspace_bundle(bundle, restore).errors
        assert json.loads((restore / WORKSPACE_CONFIG_FILENAME).read_text(encoding="utf-8")) == expected


@pytest.mark.parametrize("filename,kind", [
    (WORKSPACE_CONFIG_FILENAME, "config"), (f"Web/{CHALLENGE_META_FILENAME}", "challenge_meta"),
])
def test_import_rejects_metadata_above_runtime_file_limit(tmp_path: Path, filename: str, kind: str) -> None:
    name = f"workspace/{filename}"
    body = b'{"event_name":"Synthetic"}' + b" " * (1024 * 1024)
    manifest = {
        "format_version": PORTABILITY_FORMAT_VERSION,
        "files": [{"arcname": name, "size_bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "kind": kind}],
    }
    bundle = tmp_path / "share.tar.gz"
    _build_tar(bundle, {"manifest.json": json.dumps(manifest).encode("utf-8"), name: body})
    restore = tmp_path / "restore"

    for dry_run in (True, False):
        result = import_workspace_bundle(bundle, restore, dry_run=dry_run)
        assert any("installed size limit" in error for error in result.errors)
        assert not restore.exists()


@requires_live_import
@pytest.mark.parametrize("over_limit", [False, True])
def test_legacy_config_privacy_stamp_uses_compact_payload_and_respects_file_limit(
    tmp_path: Path, over_limit: bool,
) -> None:
    config = {"ctf_name": "x" * 475}
    archive_payload = json.dumps(config, separators=(",", ":")).encode("utf-8")
    updated = {**config, "discord_include_flag": False}
    expected = (json.dumps(updated, separators=(",", ":")) + "\n").encode("utf-8")
    limits = PortabilityLimits(max_file_bytes=len(expected) - int(over_limit))
    name = f"workspace/{WORKSPACE_CONFIG_FILENAME}"
    manifest = {
        "format_version": PORTABILITY_FORMAT_VERSION,
        "files": [{
            "arcname": name, "size_bytes": len(archive_payload),
            "sha256": hashlib.sha256(archive_payload).hexdigest(), "kind": "config",
        }],
    }
    bundle = tmp_path / "share.tar.gz"
    _build_tar(bundle, {"manifest.json": json.dumps(manifest).encode("utf-8"), name: archive_payload})
    destination = tmp_path / "restored"

    preview = import_workspace_bundle(bundle, destination, dry_run=True, limits=limits)
    assert not destination.exists()
    result = import_workspace_bundle(bundle, destination, limits=limits)
    assert result.errors == preview.errors
    if over_limit:
        assert "installed size limit" in result.errors[0]
        assert not destination.exists()
    else:
        assert not result.errors
        assert (destination / WORKSPACE_CONFIG_FILENAME).read_bytes() == expected


def test_import_rejects_paths_under_nested_destination_workspace(tmp_path: Path) -> None:
    source = tmp_path / "source"
    category = source / "Web"
    category.mkdir(parents=True)
    (category / CHALLENGE_META_FILENAME).write_text('{"id":7}', encoding="utf-8")
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors
    restore = tmp_path / "restore"
    nested = restore / "Web"
    nested.mkdir(parents=True)
    marker = nested / WORKSPACE_CONFIG_FILENAME
    marker.write_text('{"event_name":"Nested"}', encoding="utf-8")

    for dry_run in (True, False):
        result = import_workspace_bundle(bundle, restore, dry_run=dry_run)
        assert any("nested workspace boundary" in error for error in result.errors)
        assert list(nested.iterdir()) == [marker]
        assert marker.read_text(encoding="utf-8") == '{"event_name":"Nested"}'


@requires_live_import
def test_import_rolls_back_when_nested_destination_appears_during_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability

    source = tmp_path / "source"
    category = source / "Web"
    category.mkdir(parents=True)
    (category / "notes.md").write_text("Synthetic notes", encoding="utf-8")
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors
    restore = tmp_path / "restore"
    nested = restore / "Web"
    nested.mkdir(parents=True)
    marker = nested / WORKSPACE_CONFIG_FILENAME
    publish = portability._publish_file_no_replace

    def register_workspace(src: Path, dst: Path, **kwargs: Any) -> None:
        publish(src, dst, **kwargs)
        marker.write_text('{"event_name":"Nested"}', encoding="utf-8")

    monkeypatch.setattr(portability, "_publish_file_no_replace", register_workspace)
    result = import_workspace_bundle(bundle, restore)
    assert any("nested workspace boundary" in error for error in result.errors)
    assert result.files_written == 0
    assert list(nested.iterdir()) == [marker]
    assert not list(restore.glob(".ctf_import_tmp_*"))


@requires_live_import
def test_export_reports_directory_move_after_staging_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability

    source = tmp_path / "source"
    source.mkdir()
    parent = tmp_path / "output"
    parent.mkdir()
    original = tmp_path / "original"
    unlink = os.unlink
    supports_descriptors = portability.supports_dir_fd()

    def move_after_cleanup(path: Path, *, dir_fd: int | None = None) -> None:
        unlink(path, dir_fd=dir_fd)
        if Path(path).name.startswith(".ctf_bundle_"):
            parent.rename(original)
            parent.mkdir()

    monkeypatch.setattr(portability, "supports_dir_fd", lambda: supports_descriptors)
    monkeypatch.setattr(os, "unlink", move_after_cleanup)
    result = export_workspace_bundle(source, parent / "share.tar.gz")
    assert any("Bundle was published, but its output directory moved" in error for error in result.errors)
    assert list(parent.iterdir()) == []
    assert list(original.iterdir()) == [original / "share.tar.gz"]


@requires_live_import
def test_export_reports_staging_file_if_identity_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability

    source = tmp_path / "source"
    source.mkdir()
    allocate = portability.open_private_temp_file_at_fd
    file_stat = os.fstat
    staged_fd = None

    def track_stage(directory_fd: int, **kwargs: str) -> tuple[int, str]:
        nonlocal staged_fd
        fd, name = allocate(directory_fd, **kwargs)
        staged_fd = fd
        return fd, name

    def unavailable_identity(fd: int) -> os.stat_result:
        if fd == staged_fd:
            raise OSError("Synthetic identity read failure")
        return file_stat(fd)

    monkeypatch.setattr(portability, "open_private_temp_file_at_fd", track_stage)
    monkeypatch.setattr(os, "fstat", unavailable_identity)
    result = export_workspace_bundle(source, tmp_path / "share.tar.gz")
    stage, = tmp_path.glob(".ctf_bundle_*")
    assert any("A temporary file may remain" in error and str(stage) in error for error in result.errors)
    assert not (tmp_path / "share.tar.gz").exists()
    assert stage.stat().st_size == 0


def test_export_masks_short_saved_answers_as_tokens(tmp_path: Path) -> None:
    workspace = tmp_path / "source"
    challenge = workspace / "Web"
    challenge.mkdir(parents=True)
    (workspace / ".env").write_text("PASSWORD=ok\nPORT=81\n", encoding="utf-8")
    (challenge / CHALLENGE_META_FILENAME).write_text(
        json.dumps({
            "flag": "42",
            "description": "Answer 42. Status ok. Build build42, port 81.",
            "tags": ["42", "build42"],
        }),
        encoding="utf-8",
    )
    (challenge / "notes.md").write_text("Use `42` for the answer.\n", encoding="utf-8")
    bundle = tmp_path / "share.tar.gz"

    assert not export_workspace_bundle(workspace, bundle).errors
    with tarfile.open(bundle) as archive:
        metadata = archive.extractfile(f"workspace/Web/{CHALLENGE_META_FILENAME}")
        notes = archive.extractfile("workspace/Web/notes.md")
        assert metadata is not None and notes is not None
        assert json.load(metadata) == {
            "description": "Answer [REDACTED]. Status [REDACTED]. Build build42, port 81.",
            "tags": ["[REDACTED]", "build42"],
        }
        assert notes.read() == b"Use `[REDACTED]` for the answer.\n"
    assert not import_workspace_bundle(bundle, tmp_path / "restore", dry_run=True).errors


@pytest.mark.parametrize("filename", ["notes.md", CHALLENGE_META_FILENAME])
def test_export_ignores_files_in_replaced_source_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filename: str
) -> None:
    from ctfshitcli.services import portability

    source = tmp_path / "source"
    parent = source / "Web"
    parent.mkdir(parents=True)
    original = tmp_path / "original"
    content = '{"event_name":"Original"}'
    (parent / filename).write_text(content, encoding="utf-8")
    open_parent = portability._export_source_parent

    def move_before_read(path: Path, *args: Any, **kwargs: Any) -> Any:
        if path == parent:
            parent.rename(original)
            parent.mkdir()
            (parent / filename).write_text('{"event_name":"Other fixture"}', encoding="utf-8")
        return open_parent(path, *args, **kwargs)

    monkeypatch.setattr(portability, "_export_source_parent", move_before_read)
    bundle = tmp_path / "share.tar.gz"
    result = export_workspace_bundle(source, bundle)

    assert not result.errors
    assert result.files_included == ()
    assert result.skipped_entries
    assert (original / filename).read_text(encoding="utf-8") == content
    with tarfile.open(bundle) as archive:
        assert archive.getnames() == ["manifest.json"]


@pytest.mark.parametrize("overwrite", [False, True])
def test_export_reports_bundle_replaced_after_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, overwrite: bool
) -> None:
    from ctfshitcli.services import portability

    source = tmp_path / "source"
    source.mkdir()
    output = tmp_path / "share.tar.gz"
    preserved = tmp_path / "preserved.tar.gz"
    if overwrite:
        assert not export_workspace_bundle(source, output).errors
    publish = os.replace if overwrite else portability._publish_file_no_replace

    def publish_and_move(src: Path, dst: Path, **kwargs: int | None) -> None:
        publish(src, dst, **kwargs)
        output.rename(preserved)
        output.write_bytes(b"Other process's fixture")

    owner, method = (os, "replace") if overwrite else (portability, "_publish_file_no_replace")
    monkeypatch.setattr(owner, method, publish_and_move)
    result = export_workspace_bundle(source, output, overwrite=overwrite)

    assert any("Could not verify published bundle" in error for error in result.errors)
    assert not list(tmp_path.glob(".ctf_bundle_*"))
    assert output.read_bytes() == b"Other process's fixture"
    with tarfile.open(preserved) as archive:
        assert archive.getnames() == ["manifest.json"]


@pytest.mark.parametrize("authority", ["existing", "inherited", "new-nested", "env-only"])
def test_import_rejects_unverified_event_destinations(tmp_path: Path, authority: str) -> None:
    source = tmp_path / "source"
    category = source / "Web"
    category.mkdir(parents=True)
    (category / CHALLENGE_META_FILENAME).write_text('{"id":7}', encoding="utf-8")
    if authority == "new-nested":
        (source / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_url":"https://example.invalid"}', encoding="utf-8")
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors
    restore = tmp_path / "restore"
    restore.mkdir()
    marker = restore / (".env" if authority == "env-only" else WORKSPACE_CONFIG_FILENAME)
    marker.write_text("Synthetic configuration", encoding="utf-8")
    destination = restore if authority in ("existing", "env-only") else restore / "child"

    for dry_run in (True, False):
        result = import_workspace_bundle(bundle, destination, dry_run=dry_run)
        assert any("event" in error or "inside another workspace" in error for error in result.errors)
        assert result.files_written == 0
        assert list(restore.iterdir()) == [marker]
        assert marker.read_text(encoding="utf-8") == "Synthetic configuration"


def test_short_answer_lookup_preserves_boundaries_and_longest_token() -> None:
    from ctfshitcli.services.portability import _mask_short_answers

    answers = {str(value) for value in range(100, 1000)} | {"a", "a.b", "[R"}
    assert _mask_short_answers("100 999 build100 a.b a [REDACTED]", answers) == (
        "[REDACTED] [REDACTED] build100 [REDACTED] [REDACTED] [REDACTED]"
    )


@requires_live_import
def test_import_detects_environment_created_in_new_challenge_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability

    source = tmp_path / "source"
    challenge = source / "Web" / "fixture"
    challenge.mkdir(parents=True)
    (challenge / CHALLENGE_META_FILENAME).write_text('{"id":7}', encoding="utf-8")
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors
    restore = tmp_path / "restore"
    restored = restore / "Web" / "fixture"
    env_file = restored / ".env"
    publish = portability._publish_file_no_replace

    def publish_and_write_environment(src: Path, dst: Path, **kwargs: Any) -> None:
        publish(src, dst, **kwargs)
        env_file.write_text("Synthetic configuration", encoding="utf-8")

    monkeypatch.setattr(portability, "_publish_file_no_replace", publish_and_write_environment)
    result = import_workspace_bundle(bundle, restore)

    assert any("unverified event environment" in error for error in result.errors)
    assert result.files_written == 0
    assert list(restored.iterdir()) == [env_file]
    assert env_file.read_text(encoding="utf-8") == "Synthetic configuration"
    assert not list(restore.glob(".ctf_import_tmp_*"))


@requires_live_import
@pytest.mark.parametrize("limit", [1, 2])
def test_import_excludes_its_staging_directory_from_event_destination_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: int
) -> None:
    from ctfshitcli.services import portability

    source = tmp_path / "source"
    source.mkdir()
    (source / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_url":"https://fixture.example.invalid"}', encoding="utf-8")
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors
    destination = tmp_path / "destination"
    destination.mkdir()
    original_files = (destination / "a.txt", destination / "b.txt")
    for path in original_files:
        path.write_text("Existing file", encoding="utf-8")
    monkeypatch.setattr(portability, "_MAX_EVENT_DESTINATION_ENTRIES", limit)

    for dry_run in (True, False):
        result = import_workspace_bundle(bundle, destination, dry_run=dry_run)
        if limit == 2:
            assert not result.errors
        else:
            assert any("too large to verify" in error for error in result.errors)
            assert result.files_written == 0
        assert all(path.read_text(encoding="utf-8") == "Existing file" for path in original_files)
    assert (destination / WORKSPACE_CONFIG_FILENAME).exists() == (limit == 2)
    assert not list(destination.glob(".ctf_import_tmp_*"))


@requires_live_import
@pytest.mark.parametrize(("files", "existing", "limit", "fits"), [
    (("README.md",), "original.txt", 1, False),
    (("README.md",), "original.txt", 2, True),
    (("Web/README.md", "Web/notes.md"), None, 2, False),
    (("Web/README.md", "Web/notes.md"), None, 3, True),
    (("Web/README.md", "Web/notes.md"), "Web/original.txt", 4, True),
])
def test_import_preflights_planned_event_destination_growth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: tuple[str, ...],
    existing: str | None, limit: int, fits: bool,
) -> None:
    from ctfshitcli.services import portability

    config_member = f"workspace/{WORKSPACE_CONFIG_FILENAME}"
    payloads = {f"workspace/{path}": b"Portable document" for path in files}
    payloads[config_member] = b'{"ctf_url":"https://fixture.example.invalid"}'
    manifest = {
        "format_version": PORTABILITY_FORMAT_VERSION,
        "files": [{
            "arcname": name, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "kind": "config" if name == config_member else "documentation",
        } for name, data in payloads.items()],
    }
    bundle = tmp_path / "share.tar.gz"
    _build_tar(bundle, {**payloads, "manifest.json": json.dumps(manifest).encode("utf-8")})
    destination = tmp_path / "destination"
    if existing is not None:
        sentinel = destination / existing
        sentinel.parent.mkdir(parents=True)
        sentinel.write_text("Existing document", encoding="utf-8")
    monkeypatch.setattr(portability, "_MAX_EVENT_DESTINATION_ENTRIES", limit)

    preview = import_workspace_bundle(bundle, destination, dry_run=True)
    assert not (destination / WORKSPACE_CONFIG_FILENAME).exists()
    live = import_workspace_bundle(bundle, destination)
    if fits:
        assert not preview.errors and not live.errors
        assert live.files_written == len(files) + 1
        for path in files:
            assert (destination / path).read_text(encoding="utf-8") == "Portable document"
    else:
        assert any("too large to verify" in error for error in preview.errors)
        assert live.errors == preview.errors
        assert live.files_written == 0
        assert all(not (destination / path).exists() for path in files)
    assert (destination / WORKSPACE_CONFIG_FILENAME).exists() == fits
    if existing is not None:
        assert (destination / existing).read_text(encoding="utf-8") == "Existing document"
    assert not list(destination.glob(".ctf_import_tmp_*"))


@requires_live_import
@pytest.mark.parametrize("replace_staging", [False, True])
def test_import_stops_before_event_config_if_staging_directory_moves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace_staging: bool
) -> None:
    from ctfshitcli.services import portability

    source = tmp_path / "source"
    source.mkdir()
    (source / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_url":"https://fixture.example.invalid"}', encoding="utf-8")
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors
    destination = tmp_path / "destination"
    destination.mkdir()
    moved_staging = tmp_path / "moved-staging"
    sync_directory = portability._sync_import_directory

    def move_staging_after_sync(fd: int) -> None:
        sync_directory(fd)
        if not moved_staging.exists():
            staging = next(destination.glob(".ctf_import_tmp_*"))
            staging.rename(moved_staging)
            if replace_staging:
                staging.mkdir()
                (staging / "other.txt").write_text("Existing file", encoding="utf-8")

    monkeypatch.setattr(portability, "_sync_import_directory", move_staging_after_sync)
    result = import_workspace_bundle(bundle, destination)

    assert result.files_written == 0
    assert not (destination / WORKSPACE_CONFIG_FILENAME).exists()
    change = "changed" if replace_staging else "disappeared"
    assert any(f"staging directory {change} before event configuration publication" in error for error in result.errors)
    if replace_staging:
        assert next(destination.glob(".ctf_import_tmp_*/other.txt")).read_text(encoding="utf-8") == "Existing file"


@requires_live_import
@pytest.mark.parametrize("include_setting", ["", "DISCORD_INCLUDE_FLAG=\n", "DISCORD_INCLUDE_FLAG=true\n"])
def test_config_only_import_keeps_discord_opt_out_through_default_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, include_setting: str
) -> None:
    from ctfshitcli.config_manager import resolve_config

    source = tmp_path / "source"
    source.mkdir()
    (source / WORKSPACE_CONFIG_FILENAME).write_text('{"discord_include_flag":false}', encoding="utf-8")
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors

    destination = tmp_path / "destination"
    destination.mkdir()
    env_file = destination / ".env"
    original = f"CTF_URL=https://fixture.example.invalid\nCTF_TOKEN=ctfd_fixture_only\n{include_setting}"
    env_file.write_text(original, encoding="utf-8")
    assert not import_workspace_bundle(bundle, destination).errors

    monkeypatch.delenv("DISCORD_INCLUDE_FLAG", raising=False)
    monkeypatch.chdir(destination)
    assert resolve_config().discord_include_flag is False
    assert resolve_config(env_file).discord_include_flag is True
    assert env_file.read_text(encoding="utf-8") == original


@requires_live_import
@pytest.mark.parametrize(("source_setting", "exported_setting"), [
    ("DISCORD_INCLUDE_FLAG=off\n", "true"),
    ("", "false"),
    ("DISCORD_INCLUDE_FLAG=\n", "false"),
    ("SHARE_FLAGS=no\nDISCORD_INCLUDE_FLAG=${SHARE_FLAGS}\n", "true"),
    ("SHARE_FLAGS=yes\nDISCORD_INCLUDE_FLAG=${SHARE_FLAGS}\n", "false"),
    ("DISCORD_INCLUDE_FLAG=off\n#" + "x" * (300 * 1024) + "\n", "true"),
], ids=["file-opt-out", "process-opt-out", "blank", "interpolated-opt-out", "interpolated-opt-in", "large"])
def test_portability_preserves_discord_opt_out_from_environment_without_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source_setting: str, exported_setting: str,
) -> None:
    from ctfshitcli.config_manager import resolve_config

    source = tmp_path / "source"
    source.mkdir()
    (source / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name":"Synthetic fixture"}', encoding="utf-8")
    source_env = source / ".env"
    source_env_text = "CTF_TOKEN=ctfd_private_source_fixture\n" + source_setting
    source_env.write_text(source_env_text, encoding="utf-8")
    monkeypatch.setenv("DISCORD_INCLUDE_FLAG", exported_setting)
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors

    with tarfile.open(bundle) as archive:
        config_member = f"workspace/{WORKSPACE_CONFIG_FILENAME}"
        assert set(archive.getnames()) == {"manifest.json", config_member}
        config = archive.extractfile(config_member)
        assert config is not None
        content = config.read()
        assert b"ctfd_private_source_fixture" not in content
        assert json.loads(content)["discord_include_flag"] is False

    destination = tmp_path / "destination"
    destination.mkdir()
    dest_env = destination / ".env"
    dest_env_text = "CTF_URL=https://fixture.example.invalid\nCTF_TOKEN=ctfd_other_fixture\nDISCORD_INCLUDE_FLAG=true\n"
    dest_env.write_text(dest_env_text, encoding="utf-8")
    assert not import_workspace_bundle(bundle, destination).errors
    monkeypatch.chdir(destination)
    assert resolve_config().discord_include_flag is False
    assert dest_env.read_text(encoding="utf-8") == dest_env_text
    assert source_env.read_text(encoding="utf-8") == source_env_text


@requires_live_import
@pytest.mark.parametrize("legacy_archive", [False, True])
def test_portability_defaults_to_no_flag_sharing_for_untransferred_watch_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy_archive: bool,
) -> None:
    from ctfshitcli.config_manager import resolve_config

    origin = "https://fixture.example.invalid"
    source = tmp_path / "source"
    challenge = source / "Web"
    challenge.mkdir(parents=True)
    source_config = source / WORKSPACE_CONFIG_FILENAME
    source_json = {"ctf_url": origin}
    source_config.write_text(json.dumps({**source_json, "discord_include_flag": True}), encoding="utf-8")
    omitted_env = challenge / ".env"
    omitted_env.write_text(
        f"CTF_URL={origin}\nCTF_TOKEN=synthetic_source_token\nDISCORD_INCLUDE_FLAG=off\n", encoding="utf-8",
    )
    assert resolve_config(omitted_env).discord_include_flag is False

    bundle = tmp_path / "share.tar.gz"
    if legacy_archive:
        name = f"workspace/{WORKSPACE_CONFIG_FILENAME}"
        content = json.dumps(source_json).encode("utf-8")
        manifest = {
            "format_version": PORTABILITY_FORMAT_VERSION,
            "files": [{
                "arcname": name, "size_bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(), "kind": "config",
            }],
        }
        _build_tar(bundle, {"manifest.json": json.dumps(manifest).encode("utf-8"), name: content})
    else:
        assert not export_workspace_bundle(source, bundle).errors
        with tarfile.open(bundle) as archive:
            assert set(archive.getnames()) == {"manifest.json", f"workspace/{WORKSPACE_CONFIG_FILENAME}"}

    destination = tmp_path / "destination"
    destination.mkdir()
    destination_env = destination / ".env"
    credentials = f"CTF_URL={origin}\nCTF_TOKEN=synthetic_destination_token\nDISCORD_INCLUDE_FLAG=true\n"
    destination_env.write_text(credentials, encoding="utf-8")
    assert not import_workspace_bundle(bundle, destination, dry_run=True).errors
    assert set(destination.iterdir()) == {destination_env}
    assert not import_workspace_bundle(bundle, destination).errors

    restored_config = json.loads((destination / WORKSPACE_CONFIG_FILENAME).read_bytes())
    assert restored_config == {**source_json, "discord_include_flag": False}
    assert destination_env.read_text(encoding="utf-8") == credentials
    assert not (destination / "Web" / ".env").exists()
    assert json.loads(source_config.read_bytes())["discord_include_flag"] is True
    monkeypatch.chdir(destination)
    restored = resolve_config()
    assert restored.api_token == "synthetic_destination_token"
    assert restored.discord_include_flag is False


def test_export_checks_discord_privacy_expansion_before_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ctfshitcli.services import portability

    source = tmp_path / "source"
    source.mkdir()
    (source / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name":"Fixture"}', encoding="utf-8")
    env_path = source / ".env"
    env_text = 'PREFERENCE="' + " " * 85 + 'off"\nDISCORD_INCLUDE_FLAG=${PREFERENCE}\n'
    env_path.write_text(env_text, encoding="utf-8")
    monkeypatch.setattr(portability, "MAX_ENV_FILE_BYTES", 150)
    assert env_path.stat().st_size < portability.MAX_ENV_FILE_BYTES
    output = tmp_path / "bundle.tar.gz"

    for dry_run in (True, False):
        result = export_workspace_bundle(source, output, dry_run=dry_run)
        assert any("Expanded .env values exceed the limit" in error for error in result.errors)
        assert not output.exists()
        assert env_path.read_text(encoding="utf-8") == env_text


def test_export_does_not_silently_lose_privacy_when_source_env_is_excluded(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    config = source / WORKSPACE_CONFIG_FILENAME
    config.write_text('{"ctf_name":"Fixture"}', encoding="utf-8")
    linked_env = tmp_path / "original.env"
    original = "CTF_TOKEN=ctfd_private_source_fixture\nDISCORD_INCLUDE_FLAG=off\n"
    linked_env.write_text(original, encoding="utf-8")
    try:
        os.link(linked_env, source / ".env")
    except OSError:
        pytest.skip("Hardlinks unavailable")
    bundle = tmp_path / "share.tar.gz"

    for dry_run in (True, False):
        failed = export_workspace_bundle(source, bundle, dry_run=dry_run)
        assert any("could not be read safely" in error for error in failed.errors)
        assert not bundle.exists()

    config.write_text('{"ctf_name":"Fixture","discord_include_flag":false}', encoding="utf-8")
    exported = export_workspace_bundle(source, bundle)
    assert not exported.errors
    assert any("could not contribute to masking" in warning for warning in exported.warnings)
    with tarfile.open(bundle) as archive:
        config_member = archive.extractfile(f"workspace/{WORKSPACE_CONFIG_FILENAME}")
        assert config_member is not None and json.load(config_member)["discord_include_flag"] is False
        assert "workspace/.env" not in archive.getnames()
    assert (source / ".env").read_text(encoding="utf-8") == linked_env.read_text(encoding="utf-8") == original


@pytest.mark.parametrize("key", ["CTF_TOKEN", "LLM_API_KEY", "DISCORD_WEBHOOK_URL"])
def test_export_redacts_resolved_dotenv_credentials_in_retained_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str,
) -> None:
    root = tmp_path / "workspace"
    challenge = root / "Web" / "fixture"
    challenge.mkdir(parents=True)
    monkeypatch.delenv("PHASE7_PORTABLE_FIXTURE", raising=False)
    secret = "private-synthetic-fixture-value"
    (root / ".env").write_text(f"{key}=${{PHASE7_PORTABLE_FIXTURE:-{secret}}}\n", encoding="utf-8")
    (challenge / CHALLENGE_META_FILENAME).write_text(json.dumps({"name": secret}), encoding="utf-8")
    (challenge / "README.md").write_text(f"Note containing {secret}", encoding="utf-8")
    bundle = tmp_path / "share.tar.gz"

    assert not export_workspace_bundle(root, bundle).errors
    with tarfile.open(bundle) as archive:
        for filename in (CHALLENGE_META_FILENAME, "README.md"):
            member = archive.extractfile(f"workspace/Web/fixture/{filename}")
            assert member is not None
            exported = member.read().decode("utf-8")
            assert secret not in exported
            assert "[REDACTED]" in exported


def test_export_bounds_total_redaction_work_without_publishing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ctfshitcli.services import portability

    for key in ("CTF_TOKEN", "DISCORD_WEBHOOK_URL", "LLM_API_KEY", "DISCORD_INCLUDE_FLAG"):
        monkeypatch.delenv(key, raising=False)
    source = tmp_path / "source"
    challenge = source / "Web"
    challenge.mkdir(parents=True)
    (source / ".env").write_text("CTF_TOKEN=fixture-credential-one\nOTHER_TOKEN=fixture-credential-two\n", encoding="utf-8")
    (challenge / "README.md").write_text("note " * 12, encoding="utf-8")
    output = tmp_path / "bundle.tar.gz"
    output.write_bytes(b"Existing report fixture")
    monkeypatch.setattr(portability, "_MAX_EXPORT_REDACTION_WORK", 350)
    control = export_workspace_bundle(source, output, overwrite=True, dry_run=True)
    assert not control.errors and len(control.files_included) == 1
    (challenge / "notes.md").write_text("memo " * 12, encoding="utf-8")

    for dry_run in (True, False):
        result = export_workspace_bundle(source, output, overwrite=True, dry_run=dry_run)
        assert any("redaction work limit" in error for error in result.errors)
        assert output.read_bytes() == b"Existing report fixture"


def test_export_rejects_standalone_opt_out_without_a_config(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / ".env").write_text("DISCORD_INCLUDE_FLAG=off\n", encoding="utf-8")
    output = tmp_path / "bundle.tar.gz"

    for dry_run in (True, False):
        result = export_workspace_bundle(source, output, dry_run=dry_run)
        assert any("discord_include_flag=false" in error for error in result.errors)
        assert not output.exists()


def test_export_masks_normalized_saved_answers_and_multiline_headers(tmp_path: Path) -> None:
    source = tmp_path / "workspace"
    challenge = source / "Web"
    challenge.mkdir(parents=True)
    answer = "fixture\b-answer"
    (challenge / CHALLENGE_META_FILENAME).write_text(json.dumps({"flag": answer}), encoding="utf-8")
    (challenge / "README.md").write_text(
        "Saved fixture-answer\nAuthorization:\nBearer opaque-fixture-value\nNext line\n", encoding="utf-8",
    )
    output = tmp_path / "bundle.tar.gz"

    assert not export_workspace_bundle(source, output).errors
    with tarfile.open(output) as archive:
        note = archive.extractfile("workspace/Web/README.md")
        assert note is not None
        exported = note.read().decode("utf-8")
    assert exported == "Saved [REDACTED]\nAuthorization:\nBearer [REDACTED]\nNext line\n"


@requires_live_import
@pytest.mark.parametrize(("known_origin", "challenge_env", "process_origin"), [
    (True, False, False), (False, False, False), (False, True, False), (True, False, True),
])
def test_legacy_export_preserves_config_url_without_granting_challenge_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, known_origin: bool, challenge_env: bool, process_origin: bool,
) -> None:
    from ctfshitcli.services.submissions import resolve_submission_target
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    source = tmp_path / "workspace"
    challenge = source / "Web"
    challenge.mkdir(parents=True)
    (source / WORKSPACE_CONFIG_FILENAME).write_text('{"ctf_name":"Legacy fixture"}', encoding="utf-8")
    origin = "https://fixture.example.invalid"
    source_env = "CTF_TOKEN=ctfd_private_fixture\n"
    if process_origin:
        monkeypatch.setenv("CTF_URL", origin)
    else:
        source_env = "EVENT_HOST=fixture.example.invalid\nCTF_URL=https://${EVENT_HOST}\n" + source_env
    (source / ".env").write_text(source_env, encoding="utf-8")
    metadata: Dict[str, Any] = {"id": 12, "name": "Fixture"}
    if known_origin:
        metadata[PORTABLE_EVENT_ORIGIN_KEY] = origin
    if challenge_env:
        (challenge / ".env").write_text(
            "CTF_URL=https://different.example.invalid\nCTF_TOKEN=other_synthetic_fixture\n",
            encoding="utf-8",
        )
    (challenge / CHALLENGE_META_FILENAME).write_text(json.dumps(metadata), encoding="utf-8")
    output = tmp_path / "bundle.tar.gz"
    destination = tmp_path / "restored"

    assert not export_workspace_bundle(source, output).errors
    assert not import_workspace_bundle(output, destination).errors
    assert json.loads((destination / WORKSPACE_CONFIG_FILENAME).read_bytes())["ctf_url"] == origin
    assert not (destination / ".env").exists()
    assert not (destination / "Web" / ".env").exists()
    restored = json.loads((destination / "Web" / CHALLENGE_META_FILENAME).read_bytes())
    assert restored[PORTABLE_EVENT_ORIGIN_KEY] == (origin if known_origin else None)
    with pytest.raises(ValueError, match="require explicit selection"):
        resolve_submission_target(None, cwd=destination / "Web", event_url=origin)
    assert resolve_submission_target(12, cwd=destination / "Web", event_url=origin).local_dir_matches is known_origin


@requires_live_import
@pytest.mark.parametrize(("source_url", "existing_marker"), [
    (None, "missing"),
    ("https://fixture.example.invalid", "unbound"),
    ("https://fixture.example.invalid", "missing"),
    ("https://fixture.example.invalid", "foreign"),
    ("https://fixture.example.invalid", "matching"),
])
def test_restored_ids_require_explicit_selection_even_when_events_match(
    tmp_path: Path, source_url: str | None, existing_marker: str,
) -> None:
    from ctfshitcli.services.submissions import resolve_submission_target
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    source = tmp_path / "source"
    category = source / "Web"
    category.mkdir(parents=True)
    meta: Dict[str, Any] = {"id": 12, "name": "Fixture"}
    if existing_marker != "missing":
        origins = {"unbound": None, "foreign": "https://third.example.invalid", "matching": source_url}
        meta[PORTABLE_EVENT_ORIGIN_KEY] = origins[existing_marker]
    (category / CHALLENGE_META_FILENAME).write_text(json.dumps(meta), encoding="utf-8")
    if source_url:
        (source / WORKSPACE_CONFIG_FILENAME).write_text(json.dumps({"ctf_url": source_url}), encoding="utf-8")
        (source / ".env").write_text(
            f"CTF_URL={source_url}\nCTF_TOKEN=synthetic_source_fixture\n", encoding="utf-8",
        )
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors
    destination = tmp_path / "restored"
    assert not import_workspace_bundle(bundle, destination, dry_run=True).errors
    assert not import_workspace_bundle(bundle, destination).errors

    restored = json.loads((destination / "Web" / CHALLENGE_META_FILENAME).read_text(encoding="utf-8"))
    assert restored["id"] == 12
    expected_origin = source_url if existing_marker == "matching" else None
    assert restored[PORTABLE_EVENT_ORIGIN_KEY] == expected_origin
    with pytest.raises(ValueError, match="require explicit selection"):
        resolve_submission_target(None, cwd=destination / "Web", event_url="https://other.example.invalid")
    explicit = resolve_submission_target(12, cwd=destination / "Web", event_url="https://other.example.invalid")
    assert not explicit.local_dir_matches
    if source_url:
        with pytest.raises(ValueError, match="require explicit selection"):
            resolve_submission_target(None, cwd=destination / "Web", event_url=f"{source_url}:443")
        matching_explicit = resolve_submission_target(12, cwd=destination / "Web", event_url=f"{source_url}:443")
        assert matching_explicit.local_dir_matches is (expected_origin is not None)


def test_import_checks_total_size_after_recording_event_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctfshitcli.services import portability
    from ctfshitcli.workspace_manager import PORTABLE_EVENT_ORIGIN_KEY

    source = tmp_path / "source"
    category = source / "Web"
    category.mkdir(parents=True)
    for target in (category, category / "fixture"):
        target.mkdir(exist_ok=True)
        (target / CHALLENGE_META_FILENAME).write_text('{"id":12}', encoding="utf-8")
    bundle = tmp_path / "share.tar.gz"
    exported = export_workspace_bundle(source, bundle)
    assert not exported.errors
    limits = PortabilityLimits(max_total_bytes=exported.total_bytes)
    destination = tmp_path / "restored"
    original_dumps = json.dumps
    stamped = 0

    def observe_stamps(payload: Any, **kwargs: Any) -> str:
        nonlocal stamped
        if isinstance(payload, dict) and PORTABLE_EVENT_ORIGIN_KEY in payload:
            stamped += 1
        return original_dumps(payload, **kwargs)

    monkeypatch.setattr(portability.json, "dumps", observe_stamps)

    for dry_run in (True, False):
        stamped = 0
        result = import_workspace_bundle(bundle, destination, dry_run=dry_run, limits=limits)
        assert any("Installed metadata and files exceed the total size limit" in error for error in result.errors)
        assert result.files_written == 0
        assert not destination.exists()
        assert stamped == 1


@requires_live_import
def test_import_allows_doc_directory_named_attempts_json(tmp_path: Path) -> None:
    source = tmp_path / "source"
    doc = source / "attempts.json" / "notes.md"
    doc.parent.mkdir(parents=True)
    doc.write_text("# Synthetic notes\n", encoding="utf-8")
    (source / WORKSPACE_CONFIG_FILENAME).write_text(
        '{"ctf_url":"https://example.invalid"}', encoding="utf-8"
    )
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors
    destination = tmp_path / "restored"

    preview = import_workspace_bundle(bundle, destination, dry_run=True)
    assert not preview.errors
    assert not destination.exists()
    result = import_workspace_bundle(bundle, destination)

    assert not result.errors
    assert (destination / "attempts.json" / "notes.md").read_bytes() == doc.read_bytes()
    assert (destination / WORKSPACE_CONFIG_FILENAME).is_file()


@pytest.mark.parametrize(("filename", "diagnostic"), [
    (CHALLENGE_META_FILENAME, "unverified challenge metadata"),
    ("attempts.json", "unverified attempt history"),
])
def test_event_config_import_refuses_existing_unverified_challenge(
    tmp_path: Path, filename: str, diagnostic: str,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / WORKSPACE_CONFIG_FILENAME).write_text(
        '{"ctf_url":"https://example.invalid"}', encoding="utf-8"
    )
    bundle = tmp_path / "share.tar.gz"
    assert not export_workspace_bundle(source, bundle).errors
    restore = tmp_path / "restore"
    existing = restore / "Legacy" / "fixture" / filename
    existing.parent.mkdir(parents=True)
    material = (
        b'{"id":17,"name":"Existing workspace data"}' if filename == CHALLENGE_META_FILENAME
        else b'[{"challenge_id":17,"result":"correct"}]'
    )
    existing.write_bytes(material)
    for dry_run in (True, False):
        result = import_workspace_bundle(bundle, restore, dry_run=dry_run)
        assert any(diagnostic in error for error in result.errors)
        assert result.files_written == 0
        assert existing.read_bytes() == material
        assert not (restore / WORKSPACE_CONFIG_FILENAME).exists()
