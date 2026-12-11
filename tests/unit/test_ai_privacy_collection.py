"""Unit tests for AI analysis root safety, sensitive-file exclusion, filesystem safety, and bounded reads (T2.4 / T2.6)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from src.ai_assistant import (
    AIAnalysisError,
    AIResourceLimits,
    prepare_analysis_manifest,
    resolve_analysis_root,
)
from src.workspace_manager import add_challenge, init_workspace


@pytest.mark.unit
def test_resolve_analysis_root_rejects_unsafe_roots_and_accepts_challenge_dirs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    # Reject home directory and filesystem root
    with pytest.raises(AIAnalysisError, match="home directory"):
        resolve_analysis_root(fake_home)
    with pytest.raises(AIAnalysisError, match="filesystem root"):
        resolve_analysis_root(Path("/"))

    # Reject workspace root (.ctf_config.json without .challenge.json)
    ws = fake_home / "ctf_ws"
    ws.mkdir()
    init_workspace(ws, "https://ctf.example.invalid", "ctfd_synthetic_tok_1234", "Synthetic")
    with pytest.raises(AIAnalysisError, match="workspace root"):
        resolve_analysis_root(ws)

    # Reject category container containing child challenge dirs (both depth-1 and nested)
    created = add_challenge("web/easy-sqli", challenge_id=1, points=100, workspace_root=ws)
    chal_dir = Path(created["root"])
    category_dir = ws / "web"
    with pytest.raises(AIAnalysisError, match="container"):
        resolve_analysis_root(category_dir)

    nested_created = add_challenge("pwn/hard/bof", challenge_id=2, points=500, workspace_root=ws)
    assert (Path(nested_created["root"]) / ".challenge.json").is_file()
    with pytest.raises(AIAnalysisError, match="container"):
        resolve_analysis_root(ws / "pwn")

    # Accept valid challenge directory with .challenge.json
    assert resolve_analysis_root(chal_dir) == chal_dir.resolve()

    # Reject unrelated git repo root (without .challenge.json)
    git_repo = fake_home / "unrelated_repo"
    git_repo.mkdir()
    (git_repo / ".git").mkdir()
    with pytest.raises(AIAnalysisError, match="git repository"):
        resolve_analysis_root(git_repo)

    # Reject symlinked root and non-directory
    sym_root = fake_home / "sym_chal"
    sym_root.symlink_to(chal_dir)
    with pytest.raises(AIAnalysisError, match="symlink"):
        resolve_analysis_root(sym_root)

    file_target = fake_home / "not_a_dir.txt"
    file_target.write_text("hi", encoding="utf-8")
    with pytest.raises(AIAnalysisError, match="not a directory"):
        resolve_analysis_root(file_target)

    # Accept clean standalone challenge directory
    standalone = fake_home / "standalone_chal"
    standalone.mkdir()
    (standalone / "vuln.py").write_text("print('hello')\n", encoding="utf-8")
    assert resolve_analysis_root(standalone) == standalone.resolve()


@pytest.mark.unit
def test_sensitive_files_and_dirs_excluded_before_reading(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal = tmp_path / "chal"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 7, "name": "sqli"}), encoding="utf-8")

    # Protected app files and sensitive credential files
    protected_files = [
        ".ctf_config.json",
        ".env",
        ".env.local",
        "prod.env",
        "flags.csv",
        "flag.txt",
        "attempts.json",
        "ctf_client.log",
        "ctf_cache.db",
        "id_rsa",
        "private.key",
        "cert.pem",
        "credentials.json",
        "secrets.json",
        "service_account.json",
        "session.jsonl",
        "notes.tmp",
        "dl.part",
    ]
    for name in protected_files:
        p = chal / name
        p.write_text(f"SENSITIVE_{name}_CANARY", encoding="utf-8")

    # Verify protected file is NOT opened before exclusion (chmod 0o000)
    unreadable_secret = chal / "secret_key.pem"
    unreadable_secret.write_text("PRIVATE_KEY_CANARY", encoding="utf-8")
    unreadable_secret.chmod(0o000)

    # Excluded directories
    for dname, fname in [
        (".git", "config"),
        (".ssh", "id_ed25519"),
        (".venv", "lib.py"),
        ("venv", "x.py"),
        ("node_modules", "a.js"),
        ("__pycache__", "a.py"),
        ("reports", "audit.md"),
        (".hidden", "secret.txt"),
    ]:
        sub = chal / dname
        sub.mkdir()
        (sub / fname).write_text(f"DIR_CANARY_{dname}", encoding="utf-8")

    # Eligible files
    (chal / "app.py").write_text("def vuln(x):\n    return x\n", encoding="utf-8")
    (chal / "challenge.txt").write_text("Find the bug in app.py.\n", encoding="utf-8")
    (chal / "empty.py").write_text("", encoding="utf-8")

    try:
        manifest = prepare_analysis_manifest(chal)
    finally:
        unreadable_secret.chmod(0o600)

    included_rel = [f.relative_path for f in manifest.included_files]
    assert included_rel == ["app.py", "challenge.txt", "empty.py"]

    payload_text = manifest.prepared_payload_bytes.decode("utf-8")
    for name in protected_files:
        assert f"SENSITIVE_{name}_CANARY" not in payload_text
    for dname in (".git", ".ssh", ".venv", "venv", "node_modules", "__pycache__", "reports", ".hidden"):
        assert f"DIR_CANARY_{dname}" not in payload_text
    assert "PRIVATE_KEY_CANARY" not in payload_text

    # Unreadable .pem must be excluded by name/extension, not as a read error
    pem_exclusions = [e for e in manifest.excluded_entries if e.relative_path == "secret_key.pem"]
    assert len(pem_exclusions) == 1
    assert pem_exclusions[0].category == "sensitive_credential"


@pytest.mark.unit
@pytest.mark.parametrize(
    ("filename", "content"),
    [
        ("leak_ctfd.py", "TOKEN = 'ctfd_synthetic_canary_1234567890'\n"),
        ("leak_google.py", "KEY = 'AIzaSySyntheticCanaryKey1234567890'\n"),
        ("leak_github.py", "GH = 'ghp_1234567890abcdef1234567890abcdef1234'\n"),
        ("leak_aws.txt", "AWS_KEY=AKIAIOSFODNN7EXAMPLE123\n"),
        ("leak_discord.py", "HOOK = 'https://discord.com/api/webhooks/123456789012345678/CanaryWebhookSecret'\n"),
        ("leak_bearer.txt", "Authorization: Bearer super_secret_bearer_token_canary\n"),
        ("leak_pem.txt", "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B\n"),
        ("leak_url.py", "DB = 'https://admin:CanaryDbPassword123@db.example.invalid/app'\n"),
        ("leak_assign.json", '{"api_key": "canary_secret_value_999"}\n'),
        ("leak_flag.txt", "Solved earlier: CTF{synthetic_real_flag_canary}\n"),
        ("leak_extra.md", "Configured secret: custom_runtime_secret_canary\n"),
    ],
)
def test_content_level_secret_scanning_excludes_entire_file(
    tmp_path: Path,
    filename: str,
    content: str,
) -> None:
    chal = tmp_path / "chal"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 9, "name": "secrets"}), encoding="utf-8")
    (chal / "safe.py").write_text("print('safe challenge code')\n", encoding="utf-8")
    (chal / "README.md").write_text("## Flag\n```\nflag{}\n```\n", encoding="utf-8")
    (chal / filename).write_text(content, encoding="utf-8")

    manifest = prepare_analysis_manifest(
        chal,
        extra_secrets=("custom_runtime_secret_canary",),
        flag_format="CTF{}",
    )

    included_rel = [f.relative_path for f in manifest.included_files]
    assert included_rel == ["README.md", "safe.py"]

    payload_text = manifest.prepared_payload_bytes.decode("utf-8")
    assert "safe challenge code" in payload_text
    assert content.strip() not in payload_text

    excluded = {e.relative_path: e for e in manifest.excluded_entries}
    assert filename in excluded
    assert excluded[filename].category == "sensitive_credential"
    # Reason must never expose the secret value itself
    assert "canary" not in excluded[filename].reason.lower()


@pytest.mark.unit
def test_filesystem_safety_symlinks_hardlinks_fifos_unreadable_and_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal = tmp_path / "chal"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 10, "name": "fs"}), encoding="utf-8")
    (chal / "ok.py").write_text("x = 1\n", encoding="utf-8")

    outside = tmp_path / "outside.py"
    outside.write_text("OUTSIDE_SECRET = 1\n", encoding="utf-8")

    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "escape.py").write_text("ESCAPE = 1\n", encoding="utf-8")

    # Symlinked file, symlinked dir, dangling symlink, hardlinked file, FIFO, unreadable file
    (chal / "sym_file.py").symlink_to(outside)
    (chal / "sym_dir").symlink_to(outside_dir)
    (chal / "dangling.py").symlink_to(tmp_path / "does_not_exist.py")
    os.link(outside, chal / "hardlink.py")
    if hasattr(os, "mkfifo"):
        os.mkfifo(chal / "pipe.py")
    unreadable = chal / "no_read.py"
    unreadable.write_text("UNREADABLE\n", encoding="utf-8")

    # Inject PermissionError on os.open for no_read.py (independent of CAP_DAC_OVERRIDE / root)
    real_os_open = os.open

    def _guarded_open(path_or_name: object, flags: int, *args: object, **kwargs: object) -> int:
        if str(path_or_name).endswith("no_read.py"):
            raise PermissionError("Injected EACCES for no_read.py")
        return real_os_open(path_or_name, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", _guarded_open)

    manifest_posix = prepare_analysis_manifest(chal)
    assert [f.relative_path for f in manifest_posix.included_files] == ["ok.py"]
    payload_posix = manifest_posix.prepared_payload_bytes.decode("utf-8")
    assert "OUTSIDE_SECRET" not in payload_posix
    assert "ESCAPE" not in payload_posix

    # Non-POSIX fallback must behave equivalently
    monkeypatch.setattr("src.ai_assistant.supports_dir_fd", lambda: False)
    manifest_fallback = prepare_analysis_manifest(chal)
    assert [f.relative_path for f in manifest_fallback.included_files] == ["ok.py"]
    assert manifest_fallback.payload_sha256 == manifest_posix.payload_sha256


@pytest.mark.unit
def test_bounded_reading_resource_limits_and_immutable_snapshot(tmp_path: Path) -> None:
    # Validate AIResourceLimits rejects invalid values
    with pytest.raises(ValueError):
        AIResourceLimits(max_file_bytes=0)
    with pytest.raises(ValueError):
        AIResourceLimits(max_files=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        AIResourceLimits(max_total_context_bytes=100, max_file_bytes=200)
    with pytest.raises(ValueError):
        AIResourceLimits(total_deadline_seconds=float("nan"))

    chal = tmp_path / "chal"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 11, "name": "limits"}), encoding="utf-8")

    # Multibyte UTF-8 file larger than max_file_bytes (must truncate cleanly at byte boundary)
    big_text = "ü" * 200  # 400 bytes in UTF-8
    (chal / "00_binary.txt").write_bytes(b"abc\x00def")
    (chal / "00_badutf8.txt").write_bytes(b"\xff\xfe\xfd\x80")
    (chal / "01_big.txt").write_text(big_text, encoding="utf-8")
    (chal / "02_small.py").write_text("a = 1\n", encoding="utf-8")
    (chal / "03_third.py").write_text("b = 2\n", encoding="utf-8")

    # Depth exceeding max_depth=2
    deep = chal / "sub" / "too_deep"
    deep.mkdir(parents=True)
    (deep / "deep.py").write_text("DEEP = 1\n", encoding="utf-8")

    limits = AIResourceLimits(
        max_file_bytes=120,
        max_total_context_bytes=180,
        max_payload_bytes=4096,
        max_files=2,
        max_visited_entries=50,
        max_depth=2,
    )
    manifest = prepare_analysis_manifest(chal, limits=limits)

    assert [f.relative_path for f in manifest.included_files] == ["01_big.txt", "02_small.py"]
    assert manifest.included_files[0].truncated is True
    assert manifest.included_files[0].bytes_included <= 120
    assert manifest.total_context_bytes <= 180
    assert len(manifest.prepared_payload_bytes) <= 4096

    excluded_map = {e.relative_path: e.category for e in manifest.excluded_entries}
    assert excluded_map["00_binary.txt"] == "unsupported_or_ambiguous"
    assert excluded_map["00_badutf8.txt"] == "unsupported_or_ambiguous"

    # Mutating/adding files after prepare_analysis_manifest must NOT change snapshot
    snap_sha = manifest.payload_sha256
    snap_bytes = manifest.prepared_payload_bytes
    (chal / "02_small.py").write_text("MUTATED_AFTER_PREVIEW = True\n", encoding="utf-8")
    (chal / "06_added.py").write_text("ADDED_AFTER_PREVIEW = True\n", encoding="utf-8")
    assert manifest.payload_sha256 == snap_sha
    assert manifest.prepared_payload_bytes == snap_bytes


@pytest.mark.unit
def test_additional_limits_validation_preview_truncation_and_entry_cap(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from src.ai_assistant import render_analysis_preview

    with pytest.raises(ValueError):
        AIResourceLimits(total_deadline_seconds=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        AIResourceLimits(total_deadline_seconds=-1.0)
    with pytest.raises(ValueError):
        AIResourceLimits(max_total_context_bytes=500, max_payload_bytes=400)

    chal = tmp_path / "chal_cap"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 12, "name": "cap"}), encoding="utf-8")
    for i in range(6):
        (chal / f"f{i}.py").write_text(f"x = {i}\n", encoding="utf-8")

    # 1. max_visited_entries cap
    lim_entries = AIResourceLimits(max_visited_entries=3)
    m_entries = prepare_analysis_manifest(chal, limits=lim_entries)
    assert m_entries.limit_stop_reason is not None
    assert "visited entries" in m_entries.limit_stop_reason

    # 2. max_preview_entries omission + limit_stop_reason rendering
    lim_preview = AIResourceLimits(max_files=4, max_preview_entries=2)
    m_preview = prepare_analysis_manifest(chal, limits=lim_preview)
    assert m_preview.total_files == 4
    render_analysis_preview(m_preview, dry_run=True)
    out = capsys.readouterr().out
    assert "omitted from preview" in out
    assert "Collection Limit Reached" in out

    # 3. max_payload_bytes cap rejects file whose encoded JSON exceeds budget
    (chal / "big_json.txt").write_text("A" * 500, encoding="utf-8")
    lim_payload = AIResourceLimits(max_file_bytes=600, max_total_context_bytes=600, max_payload_bytes=700)
    m_payload = prepare_analysis_manifest(chal, limits=lim_payload)
    assert any(e.relative_path == "big_json.txt" and e.category == "resource_limit_excluded" for e in m_payload.excluded_entries)

    # 4. max_depth=1 excludes nested directory at depth 1
    nested = chal / "nested_dir" / "sub"
    nested.mkdir(parents=True)
    (nested / "inner.py").write_text("z = 1\n", encoding="utf-8")
    m_depth = prepare_analysis_manifest(chal, limits=AIResourceLimits(max_depth=1))
    assert any(e.relative_path == "nested_dir/sub" and e.category == "resource_limit_excluded" for e in m_depth.excluded_entries)


@pytest.mark.unit
def test_punctuation_flag_prefix_path_secret_screening_non_utf8_name_and_post_open_read_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal = tmp_path / "chal_edge"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 13, "name": "edge"}), encoding="utf-8")
    (chal / "clean.py").write_text("x = 1\n", encoding="utf-8")
    (chal / "bang_flag.txt").write_text("!CTF{punctuation_prefix_flag_canary}\n", encoding="utf-8")
    (chal / "secret_runtime_path_canary.py").write_text("print('benign body')\n", encoding="utf-8")
    (chal / "read_fail.py").write_text("print('will fail on read')\n", encoding="utf-8")

    # Non-UTF-8 surrogateescape filename on POSIX
    if os.name == "posix":
        os.close(os.open(os.fsencode(chal) + b"/bad_\xff_name.py", os.O_WRONLY | os.O_CREAT, 0o600))

    real_read = os.read
    read_fail_size = len("print('will fail on read')\n")

    def _guarded_read(fd: int, n: int) -> bytes:
        try:
            if os.fstat(fd).st_size == read_fail_size:
                raise OSError("Injected EIO during read")
        except OSError as exc:
            if "Injected EIO" in str(exc):
                raise
        return real_read(fd, n)

    monkeypatch.setattr(os, "read", _guarded_read)

    manifest = prepare_analysis_manifest(
        chal,
        extra_secrets=("secret_runtime_path_canary",),
        flag_format="!CTF{}",
    )
    assert [f.relative_path for f in manifest.included_files] == ["clean.py"]
    payload_text = manifest.prepared_payload_bytes.decode("utf-8")
    assert "punctuation_prefix_flag_canary" not in payload_text
    assert "secret_runtime_path_canary" not in payload_text
    assert all("secret_runtime_path_canary" not in e.relative_path for e in manifest.excluded_entries)
    assert any(e.relative_path == "read_fail.py" and e.reason == "file read error" for e in manifest.excluded_entries)
