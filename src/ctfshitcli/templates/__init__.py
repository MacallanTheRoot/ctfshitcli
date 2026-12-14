"""Package-native benign template resource registry and loader.

Provides deterministic, working-directory-independent access to benign
workspace scaffolding templates and utility analysis script templates via
``importlib.resources`` without import-time filesystem mutation or network I/O.
"""

from __future__ import annotations

import importlib.resources as importlib_resources
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Mapping, Optional, Tuple


class TemplateResourceError(FileNotFoundError):
    """Raised when a packaged benign template resource is missing or unreadable."""


class UnknownTemplateError(ValueError):
    """Raised when a requested template key or script name is not registered."""


@dataclass(frozen=True)
class TemplateSpec:
    """Metadata descriptor for a packaged benign template resource."""

    key: str
    kind: str
    category: str
    name: str
    description: str
    resource_path: Tuple[str, ...]
    filename: str
    executable: bool = False


WORKSPACE_TEMPLATES: Mapping[str, TemplateSpec] = MappingProxyType(
    {
        "readme": TemplateSpec(
            key="readme",
            kind="workspace",
            category="Workspace",
            name="readme",
            description="Challenge README.md documentation skeleton.",
            resource_path=("workspace", "readme.md.tmpl"),
            filename="README.md",
            executable=False,
        ),
        "notes": TemplateSpec(
            key="notes",
            kind="workspace",
            category="Workspace",
            name="notes",
            description="Challenge notes.txt scratchpad skeleton.",
            resource_path=("workspace", "notes.txt.tmpl"),
            filename="notes.txt",
            executable=False,
        ),
        "solve_generic": TemplateSpec(
            key="solve_generic",
            kind="workspace",
            category="Workspace",
            name="solve_generic",
            description="Generic Python solve.py CLI skeleton.",
            resource_path=("workspace", "solve_generic.py.tmpl"),
            filename="solve.py",
            executable=False,
        ),
        "solve_web": TemplateSpec(
            key="solve_web",
            kind="workspace",
            category="Workspace",
            name="solve_web",
            description="Web challenge requests.Session solve.py skeleton.",
            resource_path=("workspace", "solve_web.py.tmpl"),
            filename="solve.py",
            executable=False,
        ),
        "challenge_description": TemplateSpec(
            key="challenge_description",
            kind="workspace",
            category="Workspace",
            name="challenge_description",
            description="Default challenge.txt description placeholder.",
            resource_path=("workspace", "challenge_description.txt.tmpl"),
            filename="challenge.txt",
            executable=False,
        ),
    }
)


BENIGN_SCRIPT_TEMPLATES: Mapping[str, TemplateSpec] = MappingProxyType(
    {
        "pcap_http_extract": TemplateSpec(
            key="pcap_http_extract",
            kind="script",
            category="Forensics",
            name="pcap_http_extract",
            description="Extract HTTP GET/POST requests and DNS queries from a .pcap file using scapy.",
            resource_path=("scripts", "pcap_http_extract.py.tmpl"),
            filename="pcap_http_extract.py",
            executable=True,
        ),
        "strings_extractor": TemplateSpec(
            key="strings_extractor",
            kind="script",
            category="Forensics",
            name="strings_extractor",
            description="Extract interesting strings from binary files with pattern matching.",
            resource_path=("scripts", "strings_extractor.py.tmpl"),
            filename="strings_extractor.py",
            executable=True,
        ),
        "memory_dump_analyzer": TemplateSpec(
            key="memory_dump_analyzer",
            kind="script",
            category="Forensics",
            name="memory_dump_analyzer",
            description="Basic memory dump analyzer to extract strings and patterns.",
            resource_path=("scripts", "memory_dump_analyzer.py.tmpl"),
            filename="memory_dump_analyzer.py",
            executable=True,
        ),
        "z3_solver": TemplateSpec(
            key="z3_solver",
            kind="script",
            category="Reverse",
            name="z3_solver",
            description="Z3 Theorem Prover skeleton for reverse engineering and constraint solving.",
            resource_path=("scripts", "z3_solver.py.tmpl"),
            filename="z3_solver.py",
            executable=True,
        ),
        "angr_symbolic_exec": TemplateSpec(
            key="angr_symbolic_exec",
            kind="script",
            category="Reverse",
            name="angr_symbolic_exec",
            description="Angr symbolic execution template for automated binary analysis.",
            resource_path=("scripts", "angr_symbolic_exec.py.tmpl"),
            filename="angr_symbolic_exec.py",
            executable=True,
        ),
        "lsb_extract": TemplateSpec(
            key="lsb_extract",
            kind="script",
            category="Stego",
            name="lsb_extract",
            description="Extract Least Significant Bits (LSB) from PNG/BMP images.",
            resource_path=("scripts", "lsb_extract.py.tmpl"),
            filename="lsb_extract.py",
            executable=True,
        ),
        "image_header_analyzer": TemplateSpec(
            key="image_header_analyzer",
            kind="script",
            category="Stego",
            name="image_header_analyzer",
            description="Analyze and repair corrupted image headers (PNG/JPEG).",
            resource_path=("scripts", "image_header_analyzer.py.tmpl"),
            filename="image_header_analyzer.py",
            executable=True,
        ),
        "nested_extractor": TemplateSpec(
            key="nested_extractor",
            kind="script",
            category="Misc",
            name="nested_extractor",
            description="Extracts deeply nested zip/tar archives iteratively.",
            resource_path=("scripts", "nested_extractor.py.tmpl"),
            filename="nested_extractor.py",
            executable=True,
        ),
        "qr_decoder": TemplateSpec(
            key="qr_decoder",
            kind="script",
            category="Misc",
            name="qr_decoder",
            description="Decode and analyze QR codes from images.",
            resource_path=("scripts", "qr_decoder.py.tmpl"),
            filename="qr_decoder.py",
            executable=True,
        ),
        "base_converter": TemplateSpec(
            key="base_converter",
            kind="script",
            category="Misc",
            name="base_converter",
            description="Multi-base encoding/decoding tool (base64, base32, hex, binary).",
            resource_path=("scripts", "base_converter.py.tmpl"),
            filename="base_converter.py",
            executable=True,
        ),
    }
)


def _validate_resource_segments(resource_path: Tuple[str, ...]) -> None:
    if not resource_path:
        raise TemplateResourceError("Template resource path cannot be empty.")
    for segment in resource_path:
        if (
            not isinstance(segment, str)
            or not segment
            or segment in (".", "..")
            or "/" in segment
            or "\\" in segment
        ):
            raise TemplateResourceError(f"Invalid template resource segment: {segment!r}")


def _load_resource_text(resource_path: Tuple[str, ...]) -> str:
    """Load UTF-8 template text from package data (Python 3.9+ single-arg joinpath)."""
    _validate_resource_segments(resource_path)
    try:
        node = importlib_resources.files(__package__)
        for segment in resource_path:
            node = node.joinpath(segment)
        if not node.is_file():
            joined = "/".join(resource_path)
            raise TemplateResourceError(
                f"Packaged template resource not found: {__package__}/{joined}"
            )
        return node.read_text(encoding="utf-8")
    except TemplateResourceError:
        raise
    except (FileNotFoundError, ModuleNotFoundError, NotADirectoryError, OSError, UnicodeDecodeError) as exc:
        joined = "/".join(resource_path)
        raise TemplateResourceError(
            f"Unable to load packaged template resource '{__package__}/{joined}': {exc}"
        ) from exc


def get_workspace_template_spec(key: str) -> TemplateSpec:
    """Return the TemplateSpec for a registered benign workspace template."""
    spec = WORKSPACE_TEMPLATES.get(key)
    if spec is None:
        raise UnknownTemplateError(f"Workspace template '{key}' not found.")
    return spec


def load_workspace_template(key: str) -> str:
    """Load the raw UTF-8 text for a registered benign workspace template."""
    spec = get_workspace_template_spec(key)
    return _load_resource_text(spec.resource_path)


def render_workspace_template(
    key: str,
    replacements: Optional[Mapping[str, str]] = None,
) -> str:
    """Load and deterministically render a benign workspace template in a single pass."""
    content = load_workspace_template(key)
    if not replacements:
        return content
    token_map = {f"{{{{{token}}}}}": str(value) for token, value in replacements.items()}
    pattern = re.compile("|".join(re.escape(k) for k in sorted(token_map, key=len, reverse=True)))
    return pattern.sub(lambda match: token_map[match.group(0)], content)


def get_benign_script_spec(script_name: str) -> Optional[TemplateSpec]:
    """Return the TemplateSpec for a benign script template, or None if not registered."""
    return BENIGN_SCRIPT_TEMPLATES.get(script_name)


def load_benign_script_template(script_name: str) -> str:
    """Load the raw UTF-8 text for a registered benign script template."""
    spec = BENIGN_SCRIPT_TEMPLATES.get(script_name)
    if spec is None:
        raise UnknownTemplateError(f"Benign script template '{script_name}' not found.")
    return _load_resource_text(spec.resource_path)


def list_benign_script_templates() -> Tuple[TemplateSpec, ...]:
    """Return all registered benign script TemplateSpec entries in deterministic order."""
    return tuple(BENIGN_SCRIPT_TEMPLATES.values())


def get_benign_script_catalog() -> Dict[str, Dict[str, str]]:
    """Return benign script descriptions grouped by category in deterministic order."""
    grouped: Dict[str, Dict[str, str]] = {}
    for spec in BENIGN_SCRIPT_TEMPLATES.values():
        grouped.setdefault(spec.category, {})[spec.name] = spec.description
    return grouped


__all__ = [
    "BENIGN_SCRIPT_TEMPLATES",
    "TemplateResourceError",
    "TemplateSpec",
    "UnknownTemplateError",
    "WORKSPACE_TEMPLATES",
    "get_benign_script_catalog",
    "get_benign_script_spec",
    "get_workspace_template_spec",
    "list_benign_script_templates",
    "load_benign_script_template",
    "load_workspace_template",
    "render_workspace_template",
]
