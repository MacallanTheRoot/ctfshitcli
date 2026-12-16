"""Read-only advanced local reporting command (`ctf report`)."""

from __future__ import annotations

import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, List, Optional, Tuple

import click

if TYPE_CHECKING:
    from ctfshitcli.services.dayi_interop import DayiReportSummary

_REPORT_FORMATS = ("markdown", "json", "csv", "html")


def _write_report_file(target: Path, content: str) -> None:
    if os.path.lexists(target):
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            raise ValueError(f"Refusing unsafe report output target: {target}")
    if not target.parent.exists() or not target.parent.is_dir():
        raise ValueError(f"Output parent directory does not exist: {target.parent}")

    fd, tmp_name = tempfile.mkstemp(prefix=".ctf_report_", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_path, target)
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


@click.command("report")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(_REPORT_FORMATS, case_sensitive=False),
    default="markdown",
    show_default=True,
    help="Output report format.",
)
@click.option(
    "--output",
    "-o",
    "output_path",
    default=None,
    type=click.Path(path_type=Path),
    help="Optional destination file path (writes UTF-8 atomically).",
)
@click.option("--profile", "profile_name", default=None, help="Generate report for a registered local profile.")
@click.option(
    "--dayi-report",
    "dayi_reports",
    multiple=True,
    type=click.Path(path_type=Path),
    help="Optional local DayiStegoSolver report-v1.json path for provenance summary.",
)
def cmd_report(
    fmt: str = "markdown",
    output_path: Optional[Path] = None,
    profile_name: Optional[str] = None,
    dayi_reports: Tuple[Path, ...] = (),
) -> None:
    """Generate a structured read-only local workspace report."""
    from ctfshitcli.i18n import get_language, t
    from ctfshitcli.services.dayi_interop import load_dayi_report_summary
    from ctfshitcli.services.reporting import generate_local_report
    from ctfshitcli.services.stats import collect_workspace_stats
    from ctfshitcli.ui_renderer import render_error

    dayi_summaries: List[DayiReportSummary] = []
    for path in dayi_reports:
        try:
            dayi_summaries.append(load_dayi_report_summary(path))
        except (OSError, ValueError) as exc:
            render_error(t("report.error_title"), str(exc))
            sys.exit(1)

    stats = collect_workspace_stats(cwd=Path.cwd(), profile=profile_name)
    if stats.errors:
        for err in stats.errors:
            render_error(t("report.error_title"), err)
        sys.exit(1)

    rendered = generate_local_report(
        stats,
        fmt=fmt.lower(),
        language=get_language(),
        dayi_summaries=dayi_summaries,
    )

    if output_path is not None:
        try:
            _write_report_file(output_path, rendered)
        except (OSError, ValueError) as exc:
            render_error(t("report.error_title"), str(exc))
            sys.exit(1)
        return

    sys.stdout.write(rendered)
    sys.stdout.flush()
