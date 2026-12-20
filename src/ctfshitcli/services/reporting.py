"""Multi-format local reporting service (``T7.7``)."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence

from ctfshitcli import __version__
from ctfshitcli.i18n import get_language, language_context, t
from ctfshitcli.models import WorkspaceStatsReport
from ctfshitcli.output_json import SCHEMA_VERSION, serialize_stats_report, utf8_safe_display
from ctfshitcli.security import redact_text, sanitize_url, strip_control_chars
from ctfshitcli.services.dayi_interop import DayiReportSummary
from ctfshitcli.services.stats import localize_limitation

__all__ = [
    "CSV_REPORT_COLUMNS",
    "SUPPORTED_REPORT_FORMATS",
    "csv_safe_cell",
    "generate_local_report",
]

SUPPORTED_REPORT_FORMATS = ("markdown", "json", "csv", "html")

CSV_REPORT_COLUMNS = (
    "category",
    "total",
    "completed",
    "remaining",
    "completion_pct",
    "earned_points",
    "total_points",
    "local_dirs_total",
    "local_dirs_solved",
    "source",
)

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_MARKDOWN_LITERAL = str.maketrans({character: f"\\{character}" for character in "\\`*_~[]<>&"})
_MARKDOWN_BLOCK_PREFIX = re.compile(r"^(?:[-+#]|[0-9]{1,9}[.)](?= |$))")


def csv_safe_cell(value: Any) -> str:
    """Sanitize a CSV cell and guard against spreadsheet formula injection."""
    if value is None:
        return ""
    text = utf8_safe_display(strip_control_chars(redact_text(str(value))))
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _safe_text(value: Optional[str], fallback: str = "-", *, preserve_whitespace: bool = False) -> str:
    if not value:
        return fallback
    redacted = redact_text(value)
    if preserve_whitespace:
        redacted = redacted.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = utf8_safe_display(strip_control_chars(redacted, preserve_whitespace=preserve_whitespace)).strip()
    return cleaned or fallback


def _md_escape(value: str, *, table_cell: bool = False) -> str:
    text = value.replace("\r\n", "\n").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    escaped = text.translate(_MARKDOWN_LITERAL)
    if table_cell:
        # The table is split before inline parsing. An entity keeps the pipe inside the cell.
        return escaped.replace("|", "&#124;")
    # Some metadata starts a list item's content, where block syntax is still recognized.
    return _MARKDOWN_BLOCK_PREFIX.sub(lambda match: match[0][:-1] + "\\" + match[0][-1], escaped)


def _md_metadata(value: Optional[str], fallback: str = "-", *, table_cell: bool = False) -> str:
    return _md_escape(_safe_text(value, fallback, preserve_whitespace=True), table_cell=table_cell)


def _render_json_report(
    stats: WorkspaceStatsReport,
    dayi_summaries: Sequence[DayiReportSummary],
) -> str:
    stats_env = serialize_stats_report(stats)
    payload: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "report_format": "json",
        "status": stats_env["status"],
        "generated_at": stats.generated_at,
        "provenance": {
            "application": "ctfshitcli",
            "application_version": __version__,
            "data_source": stats.data_source,
            "cache_status": stats.cache_status,
            "cache_is_stale": stats.cache_is_stale,
            "cache_is_legacy": stats.cache_is_legacy,
            "cache_last_sync_at": stats.cache_last_sync_at,
            "individual_attribution_available": bool(stats.individual_attribution_available),
        },
        "stats": stats_env["data"],
        "dayi_reports": [item.to_dict() for item in dayi_summaries],
        "warnings": stats_env["warnings"],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def _render_csv_report(stats: WorkspaceStatsReport) -> str:
    import csv
    import io

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CSV_REPORT_COLUMNS)
    for row in stats.categories:
        writer.writerow(
            [
                csv_safe_cell(row.category),
                "" if row.total is None else str(row.total),
                "" if row.completed is None else str(row.completed),
                "" if row.remaining is None else str(row.remaining),
                "" if row.completion_pct is None else f"{row.completion_pct:.2f}",
                "" if row.earned_points is None else str(row.earned_points),
                "" if row.total_points is None else str(row.total_points),
                str(row.local_dirs_total),
                str(row.local_dirs_solved),
                csv_safe_cell(row.source),
            ]
        )
    return buf.getvalue()


def _render_markdown_report(
    stats: WorkspaceStatsReport,
    dayi_summaries: Sequence[DayiReportSummary],
) -> str:
    event_name = _md_metadata(stats.event_name, t("report.val.unavailable"))
    origin = sanitize_url(stats.event_origin) if stats.event_origin else t("report.val.unavailable")
    comp_str = (
        f"{stats.completed_challenges}/{stats.total_challenges} ({stats.completion_pct:.2f}%)"
        if stats.total_challenges is not None and stats.completed_challenges is not None and stats.completion_pct is not None
        else t("report.val.unavailable")
    )
    pts_str = (
        f"{stats.earned_points}/{stats.total_points} ({stats.points_pct:.2f}%)"
        if stats.total_points is not None and stats.earned_points is not None and stats.points_pct is not None
        else t("report.val.unavailable")
    )
    cov_str = (
        f"{stats.local_challenges_total} ({stats.workspace_coverage_pct:.2f}%)"
        if stats.workspace_coverage_pct is not None and stats.local_challenges_total is not None
        else (str(stats.local_challenges_total) if stats.local_challenges_total is not None else t("report.val.unavailable"))
    )

    lines: List[str] = [
        f"# {t('report.title')}",
        "",
        f"## {t('report.sec.overview')}",
        f"- **{t('report.lbl.event')}**: {event_name}",
        f"- **{t('report.lbl.origin')}**: {_md_escape(origin)}",
        f"- **{t('report.lbl.generated_at')}**: {_md_escape(stats.generated_at)}",
        "",
        f"## {t('report.sec.completion')}",
        f"- **{t('report.lbl.completion')}**: {comp_str}",
        f"- **{t('report.lbl.remaining')}**: {stats.remaining_challenges if stats.remaining_challenges is not None else '-'}",
        f"- **{t('report.lbl.attribution')}**: {t('stats.val.team_only')}",
        "",
        f"## {t('report.sec.points')}",
        f"- **{t('report.lbl.points')}**: {pts_str}",
        f"- **{t('report.lbl.points_incomplete')}**: {stats.points_incomplete}",
        "",
        f"## {t('report.sec.categories')}",
    ]

    if stats.categories:
        lines.extend(
            [
                f"| {t('stats.col.category')} | {t('stats.col.completed')} | {t('stats.col.remaining')} | {t('stats.col.pct')} | {t('stats.col.points')} | {t('stats.col.local')} |",
                "|---|---:|---:|---:|---:|---:|",
            ]
        )
        for row in stats.categories:
            done = f"{row.completed}/{row.total}" if row.total is not None and row.completed is not None else "-"
            rem = str(row.remaining) if row.remaining is not None else "-"
            pct = f"{row.completion_pct:.2f}%" if row.completion_pct is not None else "-"
            pts = (
                f"{row.earned_points}/{row.total_points}"
                if row.earned_points is not None and row.total_points is not None
                else "-"
            )
            loc = f"{row.local_dirs_solved}/{row.local_dirs_total}"
            category = _md_metadata(row.category, table_cell=True)
            lines.append(f"| {category} | {done} | {rem} | {pct} | {pts} | {loc} |")
    else:
        lines.append(f"- {t('report.val.unavailable')}")

    lines.extend(
        [
            "",
            f"## {t('report.sec.workspace')}",
            f"- **{t('report.lbl.workspace_root')}**: {_md_metadata(str(stats.workspace_root) if stats.workspace_root else None, t('report.val.unavailable'))}",
            f"- **{t('report.lbl.coverage')}**: {cov_str}",
            "",
            f"## {t('report.sec.freshness')}",
            f"- **{t('report.lbl.data_source')}**: {_md_escape(stats.data_source)}",
            f"- **{t('report.lbl.cache_status')}**: {_md_escape(stats.cache_status)}",
            f"- **{t('report.lbl.last_sync')}**: {_md_metadata(stats.cache_last_sync_at, t('report.val.unavailable'))}",
            "",
            f"## {t('report.sec.activity')}",
        ]
    )
    if stats.activity.available:
        lines.extend(
            [
                f"- **{t('report.lbl.attempts')}**: {stats.activity.accepted_attempts}/{stats.activity.total_attempts}",
                f"- **{t('report.lbl.earliest')}**: {_md_metadata(stats.activity.earliest_activity_at)}",
                f"- **{t('report.lbl.latest')}**: {_md_metadata(stats.activity.last_activity_at)}",
            ]
        )
    else:
        lines.append(f"- {t('stats.val.no_activity')}")

    lines.extend(["", f"## {t('report.sec.limitations')}"])
    if stats.limitations:
        for lim in stats.limitations:
            lines.append(f"- {_md_metadata(localize_limitation(lim))}")
    else:
        lines.append(f"- {t('report.val.none')}")

    if stats.warnings:
        lines.extend(["", f"## {t('report.sec.warnings')}"])
        for warn in stats.warnings:
            lines.append(f"- {_md_metadata(warn)}")

    lines.extend(
        [
            "",
            f"## {t('report.sec.provenance')}",
            f"- **ctfshitcli**: v{__version__}",
            f"- **{t('report.lbl.dayi_reports')}**: {len(dayi_summaries)}",
        ]
    )
    for item in dayi_summaries:
        lines.append(
            f"  - {_md_metadata(item.target_name)} ({_md_metadata(item.scan_status, 'unknown')}, "
            f"flags={item.flags_found_count}, artifacts={item.artifacts_count})"
        )

    return "\n".join(lines) + "\n"


def _render_html_report(
    stats: WorkspaceStatsReport,
    dayi_summaries: Sequence[DayiReportSummary],
) -> str:
    import html

    def esc(val: Any) -> str:
        return html.escape(utf8_safe_display(strip_control_chars(redact_text(str(val)))), quote=True)

    event_name = esc(_safe_text(stats.event_name, t("report.val.unavailable")))
    origin = esc(sanitize_url(stats.event_origin) if stats.event_origin else t("report.val.unavailable"))
    comp_str = (
        esc(f"{stats.completed_challenges}/{stats.total_challenges} ({stats.completion_pct:.2f}%)")
        if stats.total_challenges is not None and stats.completed_challenges is not None and stats.completion_pct is not None
        else esc(t("report.val.unavailable"))
    )
    pts_str = (
        esc(f"{stats.earned_points}/{stats.total_points} ({stats.points_pct:.2f}%)")
        if stats.total_points is not None and stats.earned_points is not None and stats.points_pct is not None
        else esc(t("report.val.unavailable"))
    )
    rem_str = esc(str(stats.remaining_challenges) if stats.remaining_challenges is not None else "-")
    cov_str = (
        esc(f"{stats.local_challenges_total} ({stats.workspace_coverage_pct:.2f}%)")
        if stats.workspace_coverage_pct is not None and stats.local_challenges_total is not None
        else esc(str(stats.local_challenges_total) if stats.local_challenges_total is not None else t("report.val.unavailable"))
    )
    last_sync_str = esc(_safe_text(stats.cache_last_sync_at, t("report.val.unavailable")))

    cat_rows_html: List[str] = []
    for row in stats.categories:
        done = f"{row.completed}/{row.total}" if row.total is not None and row.completed is not None else "-"
        rem = str(row.remaining) if row.remaining is not None else "-"
        pct = f"{row.completion_pct:.2f}%" if row.completion_pct is not None else "-"
        pts = (
            f"{row.earned_points}/{row.total_points}"
            if row.earned_points is not None and row.total_points is not None
            else "-"
        )
        loc = f"{row.local_dirs_solved}/{row.local_dirs_total}"
        cat_rows_html.append(
            "<tr>"
            f"<td>{esc(row.category)}</td>"
            f"<td>{esc(done)}</td>"
            f"<td>{esc(rem)}</td>"
            f"<td>{esc(pct)}</td>"
            f"<td>{esc(pts)}</td>"
            f"<td>{esc(loc)}</td>"
            "</tr>"
        )

    cat_section = (
        "<table><thead><tr>"
        f"<th scope=\"col\">{esc(t('stats.col.category'))}</th>"
        f"<th scope=\"col\">{esc(t('stats.col.completed'))}</th>"
        f"<th scope=\"col\">{esc(t('stats.col.remaining'))}</th>"
        f"<th scope=\"col\">{esc(t('stats.col.pct'))}</th>"
        f"<th scope=\"col\">{esc(t('stats.col.points'))}</th>"
        f"<th scope=\"col\">{esc(t('stats.col.local'))}</th>"
        "</tr></thead><tbody>" + "".join(cat_rows_html) + "</tbody></table>"
        if cat_rows_html
        else f"<p>{esc(t('report.val.unavailable'))}</p>"
    )

    lim_items = "".join(
        f"<li>{esc(localize_limitation(lim))}</li>" for lim in stats.limitations
    ) or f"<li>{esc(t('report.val.none'))}</li>"
    warn_section = (
        f"  <section><h2>{esc(t('report.sec.warnings'))}</h2><ul>"
        + "".join(f"<li>{esc(w)}</li>" for w in stats.warnings)
        + "</ul></section>\n"
        if stats.warnings
        else ""
    )
    dayi_items = "".join(
        f"<li>{esc(item.target_name)} ({esc(item.scan_status or 'unknown')}, "
        f"flags={item.flags_found_count}, artifacts={item.artifacts_count})</li>"
        for item in dayi_summaries
    )

    act_html = (
        f"<p>{esc(t('report.lbl.attempts'))}: {stats.activity.accepted_attempts}/{stats.activity.total_attempts} "
        f"({esc(_safe_text(stats.activity.earliest_activity_at))} .. {esc(_safe_text(stats.activity.last_activity_at))})</p>"
        if stats.activity.available
        else f"<p>{esc(t('stats.val.no_activity'))}</p>"
    )

    return (
        "<!DOCTYPE html>\n"
        f"<html lang=\"{esc(get_language())}\">\n"
        "<head>\n"
        "  <meta charset=\"utf-8\">\n"
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"  <title>{esc(t('report.title'))}</title>\n"
        "  <style>\n"
        "    :root { --bg:#121110; --panel:#1c1a17; --text:#f3efe8; --muted:#b8afa3; --ember:#e05a2b; --border:#352f29; }\n"
        "    body { margin:0; font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); line-height:1.5; padding:2rem; }\n"
        "    main { max-width:960px; margin:0 auto; }\n"
        "    header, section { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:1rem 1.25rem; margin-bottom:1rem; }\n"
        "    h1, h2 { color:var(--ember); margin-top:0; }\n"
        "    table { width:100%; border-collapse:collapse; }\n"
        "    th, td { text-align:left; padding:0.5rem; border-bottom:1px solid var(--border); }\n"
        "    @media print { body { background:#fff; color:#111; padding:0; } header, section { background:#fff; border-color:#ccc; } h1, h2 { color:#111; } }\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        "<main>\n"
        f"  <header><h1>{esc(t('report.title'))}</h1><p>{event_name} &middot; {origin}</p><p>{esc(t('report.lbl.generated_at'))}: {esc(stats.generated_at)}</p></header>\n"
        f"  <section><h2>{esc(t('report.sec.completion'))}</h2><p>{esc(t('report.lbl.completion'))}: {comp_str} &middot; {esc(t('report.lbl.remaining'))}: {rem_str}</p><p>{esc(t('report.lbl.points'))}: {pts_str} &middot; {esc(t('report.lbl.points_incomplete'))}: {esc(stats.points_incomplete)}</p><p>{esc(t('report.lbl.attribution'))}: {esc(t('stats.val.team_only'))}</p></section>\n"
        f"  <section><h2>{esc(t('report.sec.categories'))}</h2>{cat_section}</section>\n"
        f"  <section><h2>{esc(t('report.sec.workspace'))}</h2><p>{esc(t('report.lbl.workspace_root'))}: {esc(_safe_text(str(stats.workspace_root) if stats.workspace_root else None, t('report.val.unavailable')))} &middot; {esc(t('report.lbl.coverage'))}: {cov_str}</p><p>{esc(t('report.lbl.data_source'))}: {esc(stats.data_source)} ({esc(stats.cache_status)}) &middot; {esc(t('report.lbl.last_sync'))}: {last_sync_str}</p></section>\n"
        f"  <section><h2>{esc(t('report.sec.activity'))}</h2>{act_html}</section>\n"
        f"  <section><h2>{esc(t('report.sec.limitations'))}</h2><ul>{lim_items}</ul></section>\n"
        f"{warn_section}"
        f"  <section><h2>{esc(t('report.sec.provenance'))}</h2><p>ctfshitcli v{esc(__version__)} &middot; {esc(t('report.lbl.dayi_reports'))}: {len(dayi_summaries)}</p><ul>{dayi_items}</ul></section>\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


def generate_local_report(
    stats: WorkspaceStatsReport,
    *,
    fmt: str = "markdown",
    language: Optional[str] = None,
    dayi_summaries: Sequence[DayiReportSummary] = (),
) -> str:
    """Render a local workspace report in Markdown, JSON, CSV, or self-contained HTML."""
    norm_fmt = fmt.strip().lower()
    if norm_fmt not in SUPPORTED_REPORT_FORMATS:
        raise ValueError(
            f"Unsupported report format {fmt!r} (expected one of: {', '.join(SUPPORTED_REPORT_FORMATS)})."
        )
    if norm_fmt == "json":
        return _render_json_report(stats, dayi_summaries)
    if norm_fmt == "csv":
        return _render_csv_report(stats)

    with language_context(language):
        if norm_fmt == "markdown":
            return _render_markdown_report(stats, dayi_summaries)
        return _render_html_report(stats, dayi_summaries)
