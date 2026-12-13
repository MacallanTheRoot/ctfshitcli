"""Backward-compatible entry point shim for CSL-CtfShitCli."""

from ctfshitcli import cli as _cli_module
from ctfshitcli.cli import cli, main


def _bootstrap():
    """Return the authoritative ctfshitcli.cli module (legacy compatibility helper)."""
    return _cli_module


__all__ = ["_bootstrap", "cli", "main"]


if __name__ == "__main__":
    main()
