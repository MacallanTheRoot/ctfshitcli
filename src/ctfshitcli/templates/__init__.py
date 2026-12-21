"""Package-native benign template resource registry and loader.

Provides deterministic, working-directory-independent access to benign
workspace scaffolding templates via
``importlib.resources`` without import-time filesystem mutation or network I/O.
"""

from __future__ import annotations

import importlib.resources as importlib_resources
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping, Optional, Tuple


class TemplateResourceError(FileNotFoundError):
    """Raised when a packaged benign template resource is missing or unreadable."""


class UnknownTemplateError(ValueError):
    """Raised when a requested template key is not registered."""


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


__all__ = [
    "TemplateResourceError",
    "TemplateSpec",
    "UnknownTemplateError",
    "WORKSPACE_TEMPLATES",
    "get_workspace_template_spec",
    "load_workspace_template",
    "render_workspace_template",
]
