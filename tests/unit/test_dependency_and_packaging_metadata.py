"""Unit tests for dependency declarations, import boundaries, and packaging metadata."""

from __future__ import annotations

import ast
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, FrozenSet

import pytest

if sys.version_info >= (3, 11):
    import tomllib  # type: ignore[import-not-found]
else:
    tomllib = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[2]


def _parse_pyproject_fallback(text: str) -> Dict[str, Any]:
    """Minimal Python 3.9/3.10 fallback parser for standard TOML sections and arrays."""
    data: Dict[str, Any] = {}
    section_path: tuple[str, ...] = ()
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        raw = lines[idx].strip()
        idx += 1
        if not raw or raw.startswith("#"):
            continue
        if raw.startswith("[") and raw.endswith("]"):
            inner = raw[1:-1].strip()
            section_path = tuple(part.strip().strip('"').strip("'") for part in inner.split("."))
            continue
        if "=" in raw:
            key, val = [p.strip() for p in raw.split("=", 1)]
            key = key.strip('"').strip("'")
            if val.startswith("["):
                depth = val.count("[") - val.count("]")
                while depth > 0 and idx < len(lines):
                    nxt = lines[idx]
                    idx += 1
                    val += "\n" + nxt
                    depth += nxt.count("[") - nxt.count("]")
            if "#" in val and not val.startswith(('"', "'", "[")):
                val = val.split("#", 1)[0].strip()
            cleaned = re.sub(r"#.*$", "", val, flags=re.MULTILINE).strip()
            if cleaned == "true":
                parsed: Any = True
            elif cleaned == "false":
                parsed = False
            else:
                try:
                    parsed = ast.literal_eval(cleaned)
                except (SyntaxError, ValueError):
                    continue
            target = data
            for seg in section_path:
                target = target.setdefault(seg, {})
            target[key] = parsed
    return data


def _load_pyproject() -> Dict[str, Any]:
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    if tomllib is not None:
        return tomllib.loads(text)
    try:
        import tomli  # type: ignore[import-not-found]

        return tomli.loads(text)
    except ModuleNotFoundError:
        return _parse_pyproject_fallback(text)


@pytest.mark.unit
def test_pyproject_metadata_license_urls_and_dependency_policy() -> None:
    """pyproject.toml preserves version, Python floor, PEP 639 license, and organized extras."""
    data = _load_pyproject()
    project = data["project"]

    assert project["name"] == "csl-ctfshitcli"
    assert project["version"] == "3.0.0"
    assert project["requires-python"] == ">=3.9"
    assert project["license"] == "MIT"
    assert project["license-files"] == ["LICENSE"]
    assert project["urls"]["Homepage"] == "https://macallantheroot.github.io/ctfshitcli/"
    assert project["urls"]["Documentation"] == "https://macallantheroot.github.io/ctfshitcli/docs/"
    assert project["urls"]["Repository"] == "https://github.com/MacallanTheRoot/ctfshitcli"

    deps = project["dependencies"]
    assert not any(d.lower().startswith("requests") for d in deps)
    assert "aiohttp>=3.13.5; python_version < '3.10'" in deps
    assert "aiohttp>=3.14.4; python_version >= '3.10'" in deps
    assert "python-dotenv>=1.2.1; python_version < '3.10'" in deps
    assert "python-dotenv>=1.2.2; python_version >= '3.10'" in deps

    extras = project["optional-dependencies"]
    assert set(extras.keys()) >= {"test", "lint", "build", "dev"}
    assert set(extras["test"]).issubset(set(extras["dev"]))
    assert set(extras["lint"]).issubset(set(extras["dev"]))
    assert set(extras["build"]).issubset(set(extras["dev"]))

    pkg_data = data["tool"]["setuptools"]["package-data"]
    assert pkg_data["ctfshitcli.templates"] == ["workspace/*.md.tmpl", "workspace/*.txt.tmpl"]

    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text
    assert "macallantheroot" in license_text

    req_lines = [
        line.strip()
        for line in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert req_lines == deps


@pytest.mark.unit
def test_all_src_third_party_imports_map_to_declared_runtime_dependencies() -> None:
    """Every third-party module imported in src/ is declared in pyproject.toml dependencies."""
    import_to_dist = {
        "aiohttp": "aiohttp",
        "click": "click",
        "dotenv": "python-dotenv",
        "pydantic": "pydantic",
        "rich": "rich",
        "watchdog": "watchdog",
        "yarl": "yarl",
    }

    stdlib_names: FrozenSet[str] = getattr(
        sys,
        "stdlib_module_names",
        frozenset({"fcntl", "msvcrt", "winreg"}),
    )
    stdlib_dir = Path(os.__file__).resolve().parent

    def _is_stdlib(mod: str) -> bool:
        if mod in stdlib_names or mod in sys.builtin_module_names:
            return True
        spec = importlib.util.find_spec(mod)
        if spec is None or spec.origin is None:
            return False
        if spec.origin in ("built-in", "frozen"):
            return True
        origin_path = Path(spec.origin).resolve()
        return stdlib_dir in origin_path.parents and "site-packages" not in origin_path.parts

    found_top_levels = set()
    for py_file in sorted((REPO_ROOT / "src").rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top not in ("ctfshitcli", "csl_ctf_entry") and not _is_stdlib(top):
                        found_top_levels.add(top)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                if top not in ("ctfshitcli", "csl_ctf_entry") and not _is_stdlib(top):
                    found_top_levels.add(top)

    assert "requests" not in found_top_levels
    assert found_top_levels == set(import_to_dist.keys())

    data = _load_pyproject()
    declared_names = {
        dep.split(";")[0].split(">=")[0].split("==")[0].strip().lower()
        for dep in data["project"]["dependencies"]
    }
    for top in found_top_levels:
        assert import_to_dist[top] in declared_names


@pytest.mark.unit
def test_core_lightweight_modules_do_not_pull_heavy_runtime_dependencies() -> None:
    """Importing exceptions, models, templates, and submission_outcomes avoids heavy deps."""
    env = os.environ.copy()
    repo_src = str(REPO_ROOT / "src")
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([repo_src, existing_pp]) if existing_pp else repo_src

    probe = (
        "import sys, "
        "ctfshitcli.exceptions, "
        "ctfshitcli.models, "
        "ctfshitcli.templates, "
        "ctfshitcli.submission_outcomes; "
        "heavy = {'aiohttp', 'click', 'rich', 'watchdog', 'pydantic', 'requests'}; "
        "loaded = heavy.intersection(sys.modules); "
        "assert not loaded, f'Unexpected heavy imports: {loaded}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
