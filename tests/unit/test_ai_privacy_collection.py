"""Unit tests for AI analysis root safety, sensitive-file exclusion, filesystem safety, and bounded reads (T2.4 / T2.6)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from ctfshitcli.ai_assistant import (
    AIAnalysisError,
    AIResourceLimits,
    prepare_analysis_manifest,
    resolve_analysis_root,
)
from ctfshitcli.workspace_manager import add_challenge, init_workspace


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
    from ctfshitcli.security import supports_dir_fd as _orig_supports_dir_fd

    orig_posix_supported = _orig_supports_dir_fd()
    real_os_open = os.open

    def _guarded_open(path_or_name: object, flags: int, *args: object, **kwargs: object) -> int:
        if str(path_or_name).endswith("no_read.py"):
            raise PermissionError("Injected EACCES for no_read.py")
        return real_os_open(path_or_name, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", _guarded_open)
    monkeypatch.setattr("ctfshitcli.ai_assistant.supports_dir_fd", lambda: orig_posix_supported)

    manifest_posix = prepare_analysis_manifest(chal)
    assert [f.relative_path for f in manifest_posix.included_files] == ["ok.py"]
    payload_posix = manifest_posix.prepared_payload_bytes.decode("utf-8")
    assert "OUTSIDE_SECRET" not in payload_posix
    assert "ESCAPE" not in payload_posix

    # Non-POSIX fallback must behave equivalently
    monkeypatch.setattr("ctfshitcli.ai_assistant.supports_dir_fd", lambda: False)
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
    from ctfshitcli.ai_assistant import render_analysis_preview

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


@pytest.mark.unit
def test_bounded_directory_enumeration_posix_and_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chal = tmp_path / "chal_enum"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 14, "name": "enum"}), encoding="utf-8")
    (chal / "a_dir").mkdir()
    (chal / "a_dir" / "x.py").write_text("x = 1\n", encoding="utf-8")
    (chal / "a_dir" / "y.py").write_text("y = 2\n", encoding="utf-8")
    (chal / "b.py").write_text("b = 3\n", encoding="utf-8")
    (chal / "c.py").write_text("c = 4\n", encoding="utf-8")

    # Never allow unrestricted os.listdir() inside walkers
    def _forbid_listdir(*_args: object, **_kwargs: object) -> list[str]:
        raise AssertionError("Unbounded os.listdir() must not be used in AI walkers")

    for posix_mode in (True, False):
        with monkeypatch.context() as mp:
            mp.setattr(os, "listdir", _forbid_listdir)
            if not posix_mode:
                mp.setattr("ctfshitcli.ai_assistant.supports_dir_fd", lambda: False)

            # 1. Exact budget boundary: 6 total entries (.challenge.json, a_dir, b.py, c.py, a_dir/x.py, a_dir/y.py)
            exact_manifest = prepare_analysis_manifest(chal, limits=AIResourceLimits(max_visited_entries=6))
            assert [f.relative_path for f in exact_manifest.included_files] == [
                "a_dir/x.py",
                "a_dir/y.py",
                "b.py",
                "c.py",
            ]
            assert exact_manifest.limit_stop_reason is None

            # 2. Overflow by 1: max_visited_entries=5 -> root takes 4, a_dir needs 2 (> remaining 1)
            overflow_manifest = prepare_analysis_manifest(chal, limits=AIResourceLimits(max_visited_entries=5))
            assert overflow_manifest.limit_stop_reason is not None
            assert "visited entries" in overflow_manifest.limit_stop_reason
            assert any(
                e.relative_path == "a_dir" and e.category == "resource_limit_excluded"
                for e in overflow_manifest.excluded_entries
            )

    # 3. Oversized directory with instrumented os.scandir() + mid-iteration OSError cleanup
    big_chal = tmp_path / "chal_big_enum"
    big_chal.mkdir()
    (big_chal / ".challenge.json").write_text(json.dumps({"id": 15, "name": "big_enum"}), encoding="utf-8")
    for i in range(20):
        (big_chal / f"f_{i:02d}.py").write_text(f"v = {i}\n", encoding="utf-8")

    real_scandir = os.scandir
    stats: dict[str, object] = {"opened": 0, "closed": 0, "yielded": 0, "target_types": []}

    class _InstrumentedScandir:
        def __init__(self, path_or_fd: object, *, fail_after: int | None = None) -> None:
            self._inner = real_scandir(path_or_fd)  # type: ignore[arg-type]
            self._fail_after = fail_after
            self._seen = 0
            stats["opened"] = int(stats["opened"]) + 1  # type: ignore[arg-type]
            types_list = stats["target_types"]
            assert isinstance(types_list, list)
            types_list.append(type(path_or_fd))

        def __enter__(self) -> "_InstrumentedScandir":
            self._inner.__enter__()
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            self.close()

        def close(self) -> None:
            stats["closed"] = int(stats["closed"]) + 1  # type: ignore[arg-type]
            self._inner.close()

        def __iter__(self) -> "_InstrumentedScandir":
            return self

        def __next__(self) -> os.DirEntry[str]:
            if self._fail_after is not None and self._seen >= self._fail_after:
                raise OSError("Injected mid-iteration scandir failure")
            entry = next(self._inner)
            self._seen += 1
            stats["yielded"] = int(stats["yielded"]) + 1  # type: ignore[arg-type]
            return entry

    with monkeypatch.context() as mp:
        mp.setattr(os, "listdir", _forbid_listdir)
        mp.setattr(os, "scandir", lambda p: _InstrumentedScandir(p))
        big_manifest = prepare_analysis_manifest(big_chal, limits=AIResourceLimits(max_visited_entries=4))
        assert big_manifest.limit_stop_reason is not None
        assert "visited entries" in big_manifest.limit_stop_reason
        assert int(stats["opened"]) >= 1  # type: ignore[arg-type]
        assert stats["closed"] == stats["opened"]
        assert int(stats["yielded"]) <= 5  # type: ignore[arg-type]  # remaining (4) + 1 overflow-detection entry
        from ctfshitcli.security import supports_dir_fd as _real_supports_dir_fd

        if _real_supports_dir_fd():
            assert int in stats["target_types"]  # type: ignore[operator]

        # Fallback mode with instrumented scandir receives Path
        stats = {"opened": 0, "closed": 0, "yielded": 0, "target_types": []}
        mp.setattr("ctfshitcli.ai_assistant.supports_dir_fd", lambda: False)
        big_fallback = prepare_analysis_manifest(big_chal, limits=AIResourceLimits(max_visited_entries=4))
        assert big_fallback.limit_stop_reason is not None
        assert Path in stats["target_types"] or any(issubclass(t, Path) for t in stats["target_types"])  # type: ignore[arg-type]

    # Mid-iteration OSError must close scandir cleanly AND charge yielded entries against siblings (POSIX & fallback)
    sibling_chal = tmp_path / "chal_mid_err"
    sibling_chal.mkdir()
    (sibling_chal / ".challenge.json").write_text(json.dumps({"id": 16, "name": "mid_err"}), encoding="utf-8")
    (sibling_chal / "a_err").mkdir()
    (sibling_chal / "a_err" / "1.py").write_text("a = 1\n", encoding="utf-8")
    (sibling_chal / "a_err" / "2.py").write_text("a = 2\n", encoding="utf-8")
    (sibling_chal / "b_dir").mkdir()
    (sibling_chal / "b_dir" / "3.py").write_text("b = 3\n", encoding="utf-8")
    (sibling_chal / "b_dir" / "4.py").write_text("b = 4\n", encoding="utf-8")

    for use_fallback in (False, True):
        stats = {"opened": 0, "closed": 0, "yielded": 0, "target_types": []}

        def _scandir_fail_a_err(p: object) -> object:
            # Fail after 1 entry when scanning a_err (opened after root's 3 entries)
            if int(stats["opened"]) == 1:  # type: ignore[arg-type]
                return _InstrumentedScandir(p, fail_after=1)
            return _InstrumentedScandir(p)

        with monkeypatch.context() as mp:
            mp.setattr(os, "listdir", _forbid_listdir)
            mp.setattr(os, "scandir", _scandir_fail_a_err)
            if use_fallback:
                mp.setattr("ctfshitcli.ai_assistant.supports_dir_fd", lambda: False)
            # Budget 5: root uses 3 (.challenge.json, a_err, b_dir), a_err yields 1 before OSError (4 total),
            # leaving 1 entry for b_dir which has 2 entries -> b_dir overflows budget!
            err_manifest = prepare_analysis_manifest(sibling_chal, limits=AIResourceLimits(max_visited_entries=5))
        assert int(stats["opened"]) >= 2  # type: ignore[arg-type]
        assert stats["closed"] == stats["opened"]
        assert err_manifest.limit_stop_reason is not None
        assert "visited entries" in err_manifest.limit_stop_reason
        assert err_manifest.included_files == ()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_analysis_root_classification_depth_budget_inaccessible_and_zero_network(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import aiohttp

    from ctfshitcli import ai_assistant

    # 1. Valid metadata-backed challenge directory accepts deep subdirectories
    meta_chal = tmp_path / "meta_chal"
    (meta_chal / "d1" / "d2" / "d3" / "d4").mkdir(parents=True)
    (meta_chal / ".challenge.json").write_text(json.dumps({"id": 20, "name": "meta"}), encoding="utf-8")
    (meta_chal / "d1" / "d2" / "d3" / "d4" / "deep.py").write_text("x = 1\n", encoding="utf-8")
    assert resolve_analysis_root(meta_chal) == meta_chal.resolve()

    # 2. Ordinary standalone challenge directory (depth 3) + excluded deep dir is accepted
    standalone = tmp_path / "standalone_ok"
    (standalone / "src" / "pkg" / "sub").mkdir(parents=True)
    (standalone / "src" / "pkg" / "sub" / "file.py").write_text("x = 1\n", encoding="utf-8")
    (standalone / "node_modules" / "a" / "b" / "c" / "d" / "e").mkdir(parents=True)
    (standalone / "node_modules" / "a" / "b" / "c" / "d" / "e" / "f.js").write_text("x = 1\n", encoding="utf-8")
    assert resolve_analysis_root(standalone) == standalone.resolve()

    # 3. Nested challenge/workspace container rejected
    ws_container = tmp_path / "ws_container"
    (ws_container / "sub").mkdir(parents=True)
    (ws_container / "sub" / ".ctf_config.json").write_text("{}", encoding="utf-8")
    with pytest.raises(AIAnalysisError, match="container"):
        resolve_analysis_root(ws_container)

    # 4. Entry-budget exhaustion rejected
    budget_dir = tmp_path / "budget_dir"
    budget_dir.mkdir()
    for i in range(8):
        (budget_dir / f"f{i}.py").write_text("x = 1\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(ai_assistant, "_ROOT_CLASSIFICATION_MAX_ENTRIES", 5)
        with pytest.raises(AIAnalysisError, match="too large"):
            resolve_analysis_root(budget_dir)

    # 5. Relevant directory beyond classification depth rejected
    too_deep = tmp_path / "too_deep"
    (too_deep / "d1" / "d2" / "d3" / "d4").mkdir(parents=True)
    (too_deep / "d1" / "d2" / "d3" / "d4" / "a.py").write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(AIAnalysisError, match="depth"):
        resolve_analysis_root(too_deep)

    # 6. Inaccessible child directory rejected (privilege-independent PermissionError)
    locked = tmp_path / "locked_standalone"
    (locked / "locked_child").mkdir(parents=True)
    real_scandir = os.scandir

    def _deny_child_scandir(path_or_fd: object) -> object:
        if str(path_or_fd).endswith("locked_child"):
            raise PermissionError("Injected EACCES on locked_child")
        return real_scandir(path_or_fd)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(os, "scandir", _deny_child_scandir)
        with pytest.raises(AIAnalysisError, match="(?i)inaccessible"):
            resolve_analysis_root(locked)

    # 7. Zero outbound requests when root classification fails
    http_calls = 0

    def _forbid_http(*_args: object, **_kwargs: object) -> object:
        nonlocal http_calls
        http_calls += 1
        raise AssertionError("Outbound network call must not occur on root classification failure")

    with monkeypatch.context() as mp:
        mp.setattr(aiohttp, "ClientSession", _forbid_http)
        ok = await ai_assistant.analyze_challenge_with_llm(
            too_deep,
            "AIzaSySyntheticTestKey0001",
            auto_approve=True,
        )
    assert ok is False
    assert http_calls == 0

    # 8. Marked parent challenge excludes nested child challenge/workspace directories (POSIX & fallback)
    marked_parent = tmp_path / "marked_parent"
    (marked_parent / "nested_chal").mkdir(parents=True)
    (marked_parent / ".challenge.json").write_text(json.dumps({"id": 21, "name": "parent"}), encoding="utf-8")
    (marked_parent / "parent.py").write_text("p = 1\n", encoding="utf-8")
    (marked_parent / "nested_chal" / ".challenge.json").write_text(
        json.dumps({"id": 22, "name": "nested"}), encoding="utf-8"
    )
    (marked_parent / "nested_chal" / "nested_secret.py").write_text("NESTED_CANARY = 1\n", encoding="utf-8")
    for use_fallback in (False, True):
        with monkeypatch.context() as mp:
            if use_fallback:
                mp.setattr("ctfshitcli.ai_assistant.supports_dir_fd", lambda: False)
            m_parent = prepare_analysis_manifest(marked_parent)
        assert [f.relative_path for f in m_parent.included_files] == ["parent.py"]
        assert "NESTED_CANARY" not in m_parent.prepared_payload_bytes.decode("utf-8")
        assert any(
            e.relative_path == "nested_chal" and e.category == "excluded_directory"
            for e in m_parent.excluded_entries
        )

    # 9. Flag-matching filename is redacted in ExcludedAnalysisEntry, and lone surrogates are safe
    flag_dir = tmp_path / "flag_name_chal"
    flag_dir.mkdir()
    (flag_dir / ".challenge.json").write_text(json.dumps({"id": 23, "name": "flagname"}), encoding="utf-8")
    (flag_dir / "CTF{secret_flag_in_filename}.py").write_text("x = 1\n", encoding="utf-8")
    m_flag = prepare_analysis_manifest(flag_dir, flag_format="CTF{}")
    assert m_flag.included_files == ()
    assert "secret_flag_in_filename" not in m_flag.prepared_payload_bytes.decode("utf-8")
    assert any(
        e.category == "sensitive_credential" and "[REDACTED]" in e.relative_path
        for e in m_flag.excluded_entries
    )
    assert all("secret_flag_in_filename" not in e.relative_path for e in m_flag.excluded_entries)
    assert ai_assistant._safe_utf8_display_path("bad_\ud800_name.py") is not None

    # 10. Disappearing root between resolve_analysis_root and open raises AIAnalysisError
    from ctfshitcli.security import supports_dir_fd as _orig_supports_dir_fd

    orig_posix = _orig_supports_dir_fd()
    real_os_open = os.open

    def _missing_root_open(path_or_name: object, flags: int, *args: object, **kwargs: object) -> int:
        if str(path_or_name) == str(flag_dir.resolve()):
            raise FileNotFoundError("Injected ENOENT for root")
        return real_os_open(path_or_name, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", _missing_root_open)
    monkeypatch.setattr("ctfshitcli.ai_assistant.supports_dir_fd", lambda: orig_posix)
    if orig_posix:
        with pytest.raises(AIAnalysisError, match="not accessible"):
            prepare_analysis_manifest(flag_dir)
