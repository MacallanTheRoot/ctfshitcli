"""Namespace migration, compatibility shim, and ordinary import-collision tests."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

import csl_ctf_entry
import ctfshitcli
import ctfshitcli.api_client
import ctfshitcli.cli
import ctfshitcli.ui_renderer


@pytest.mark.unit
def test_namespaced_package_and_entry_shims_preserve_identity() -> None:
    """Authoritative `ctfshitcli`, `csl_ctf_entry`, and repo-root `main` share singletons."""
    import main as root_main

    assert ctfshitcli.__version__ == "3.0.0"
    assert csl_ctf_entry._bootstrap() is ctfshitcli.cli
    assert csl_ctf_entry.cli is ctfshitcli.cli.cli
    assert csl_ctf_entry.main is ctfshitcli.cli.main
    assert root_main.cli is ctfshitcli.cli.cli
    assert root_main.main is ctfshitcli.cli.main
    assert root_main._setup_logging is ctfshitcli.cli._setup_logging
    assert ctfshitcli.api_client.APIError is sys.modules["ctfshitcli.api_client"].APIError
    assert ctfshitcli.ui_renderer.console is sys.modules["ctfshitcli.ui_renderer"].console


@pytest.mark.unit
def test_csl_ctf_entry_bootstrap_does_not_mutate_sys_path() -> None:
    """`csl_ctf_entry._bootstrap()` must not inject paths into `sys.path`."""
    before = list(sys.path)
    mod = csl_ctf_entry._bootstrap()
    assert mod is ctfshitcli.cli
    assert list(sys.path) == before


@pytest.mark.unit
def test_setup_logging_reuses_single_ctf_file_handler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Repeated `_setup_logging` calls reuse one `_CTFFileHandler` without duplication."""
    monkeypatch.chdir(tmp_path)
    ctfshitcli.cli._setup_logging("INFO")
    ctfshitcli.cli._setup_logging("DEBUG")
    ctf_handlers = [
        h for h in logging.getLogger().handlers if isinstance(h, ctfshitcli.cli._CTFFileHandler)
    ]
    assert len(ctf_handlers) == 1
    assert Path(ctf_handlers[0].baseFilename).resolve() == (tmp_path / "ctf_client.log").resolve()


@pytest.mark.cli
def test_python_m_ctfshitcli_and_root_main_cli_work_without_duplicate_banner(tmp_path: Path) -> None:
    """Both `python -m ctfshitcli` and repo-root `python main.py` preserve single banner and help."""
    repo_root = Path(__file__).resolve().parents[2]
    env = os.environ.copy()
    repo_src = str(repo_root / "src")
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([repo_src, existing_pp]) if existing_pp else repo_src

    proc_mod = subprocess.run(
        [sys.executable, "-m", "ctfshitcli"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_mod.returncode == 0
    assert proc_mod.stdout.count("CSC - CtfShitCli") == 1

    proc_help = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "--help"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_help.returncode == 0
    assert "Usage:" in proc_help.stdout

    proc_main = subprocess.run(
        [sys.executable, str(repo_root / "main.py"), "--help"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_main.returncode == 0
    assert "Usage:" in proc_main.stdout


@pytest.mark.cli
def test_ordinary_import_collision_with_synthetic_main_and_src(tmp_path: Path) -> None:
    """
    Running `ctfshitcli` from a directory containing unrelated `main.py` and `src/`
    must not load the colliding modules or double-load `ctfshitcli`.
    """
    collide_dir = tmp_path / "colliding_cwd"
    collide_dir.mkdir()
    (collide_dir / "main.py").write_text(
        'raise RuntimeError("UNRELATED main.py WAS IMPORTED")\n',
        encoding="utf-8",
    )
    (collide_dir / "src").mkdir()
    (collide_dir / "src" / "__init__.py").write_text(
        'raise RuntimeError("UNRELATED src/__init__.py WAS IMPORTED")\n',
        encoding="utf-8",
    )
    (collide_dir / "src" / "config_manager.py").write_text(
        'raise RuntimeError("UNRELATED src/config_manager.py WAS IMPORTED")\n',
        encoding="utf-8",
    )

    repo_src = str(Path(__file__).resolve().parents[2] / "src")
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join([str(collide_dir), repo_src])

    # 1. Verify import isolation and single-load identity
    probe = (
        "import sys, ctfshitcli, ctfshitcli.cli, csl_ctf_entry; "
        "assert 'main' not in sys.modules; "
        "assert 'src' not in sys.modules; "
        "assert csl_ctf_entry._bootstrap() is ctfshitcli.cli; "
        "assert ctfshitcli.__version__ == '3.0.0'"
    )
    proc_probe = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(collide_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_probe.returncode == 0, proc_probe.stderr

    # 2. Verify CLI execution in colliding CWD (root banner, help, offline init/add/script)
    proc_root = subprocess.run(
        [sys.executable, "-m", "ctfshitcli"],
        cwd=str(collide_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_root.returncode == 0, proc_root.stderr
    assert proc_root.stdout.count("CSC - CtfShitCli") == 1

    proc_init = subprocess.run(
        [
            sys.executable,
            "-m",
            "ctfshitcli",
            "init",
            "https://ctf.example.invalid",
            "-t",
            "ctfd_dummy_0000",
            "--name",
            "Collision Smoke",
        ],
        cwd=str(collide_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_init.returncode == 0, proc_init.stderr

    ws_dir = collide_dir / "collision-smoke"
    proc_add = subprocess.run(
        [sys.executable, "-m", "ctfshitcli", "add", "web/collide-chal", "--id", "1", "--points", "100"],
        cwd=str(ws_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_add.returncode == 0, proc_add.stderr
    assert (ws_dir / "web" / "collide-chal" / ".challenge.json").is_file()
