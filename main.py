#!/usr/bin/env python3
"""Source-checkout backward-compatibility shim for `python main.py`."""

from __future__ import annotations

import sys
from pathlib import Path

try:
    from ctfshitcli.cli import _setup_logging, cli, main
except ModuleNotFoundError:
    _src_dir = str(Path(__file__).resolve().parent / "src")
    if _src_dir not in sys.path:
        sys.path.insert(0, _src_dir)
    from ctfshitcli.cli import _setup_logging, cli, main

__all__ = ["_setup_logging", "cli", "main"]


if __name__ == "__main__":
    main()
