"""Isolated subprocess tests for static shell autocompletion (T6.7)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_SRC = str(Path(__file__).resolve().parents[2] / "src")


def _subproc_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([REPO_SRC, existing]) if existing else REPO_SRC
    env["LC_ALL"] = "C.UTF-8"
    env["CTF_TOKEN"] = "ctfd_CANARY_COMPLETION_SECRET_9911"
    env["LLM_API_KEY"] = "AIzaSyCanaryCompletionSecret123456"
    if extra:
        env.update(extra)
    return env


@pytest.mark.cli
@pytest.mark.parametrize("shell", ["bash", "zsh", "fish"])
def test_completion_script_generation_and_shell_syntax(tmp_path: Path, shell: str) -> None:
    """`ctf completion <shell>` emits static completion script in 0o555 cwd with zero secrets/logs."""
    ro_dir = tmp_path / f"ro_{shell}"
    ro_dir.mkdir()
    os.chmod(ro_dir, 0o555)
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "ctfshitcli", "completion", shell],
            cwd=str(ro_dir),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() != ""
        assert "_CTF_COMPLETE" in proc.stdout
        assert "CSC - CtfShitCli" not in proc.stdout
        assert "\x1b" not in proc.stdout
        assert "ctfd_CANARY_COMPLETION_SECRET_9911" not in proc.stdout + proc.stderr
        assert "AIzaSyCanaryCompletionSecret123456" not in proc.stdout + proc.stderr
        assert not (ro_dir / "ctf_client.log").exists()

        shell_bin = shutil.which(shell)
        if shell in ("bash", "zsh") and shell_bin is not None:
            syntax = subprocess.run(
                [shell_bin, "-n"],
                input=proc.stdout,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert syntax.returncode == 0, f"{shell} -n failed: {syntax.stderr}"
    finally:
        os.chmod(ro_dir, 0o755)


@pytest.mark.cli
@pytest.mark.parametrize("complete_var", ["bash_complete", "zsh_complete", "fish_complete"])
def test_native_click_completion_protocol_static_items(tmp_path: Path, complete_var: str) -> None:
    """Click _CTF_COMPLETE protocol returns static commands, subcommands, options, and choices."""
    ro_dir = tmp_path / f"proto_{complete_var}"
    ro_dir.mkdir()
    os.chmod(ro_dir, 0o555)
    try:
        def _run_complete(comp_words: str, comp_cword_idx: str, fish_incomplete: str = "") -> str:
            cword_val = fish_incomplete if complete_var == "fish_complete" else comp_cword_idx
            proc = subprocess.run(
                [sys.executable, "-m", "ctfshitcli"],
                cwd=str(ro_dir),
                env=_subproc_env(
                    {
                        "_CTF_COMPLETE": complete_var,
                        "COMP_WORDS": comp_words,
                        "COMP_CWORD": cword_val,
                    }
                ),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
            )
            assert proc.returncode == 0, proc.stderr
            assert "ctfd_CANARY_COMPLETION_SECRET_9911" not in proc.stdout
            assert not (ro_dir / "ctf_client.log").exists()
            return proc.stdout

        # 1. Top-level commands (hidden 'scrape' excluded, 'profile' & 'completion' included)
        top_out = _run_complete("ctf ", "1")
        assert "list" in top_out
        assert "profile" in top_out
        assert "completion" in top_out
        assert "scrape" not in top_out

        # 2. Subcommands for profile & hint
        prof_out = _run_complete("ctf profile ", "2")
        for sub in ("list", "show", "add", "use", "remove"):
            assert sub in prof_out

        hint_out = _run_complete("ctf hint ", "2")
        assert "list" in hint_out
        assert "unlock" in hint_out

        # 3. Options for list
        list_opt_out = _run_complete("ctf list --", "2", "--")
        for opt in ("--offline", "--search", "--solved", "--unsolved", "--json", "--profile"):
            assert opt in list_opt_out

        # 4. Choice completion for completion shell and --log-level
        comp_out = _run_complete("ctf completion ", "2")
        for sh in ("bash", "zsh", "fish"):
            assert sh in comp_out

        log_out = _run_complete("ctf --log-level ", "2")
        assert "info" in log_out.lower()

        # 5. Static key completion for `ctf set`
        set_out = _run_complete("ctf set fl", "2", "fl")
        assert "flag_format" in set_out
    finally:
        os.chmod(ro_dir, 0o755)
