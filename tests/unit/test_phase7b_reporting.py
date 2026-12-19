"""Unit tests for T7.7 multi-format local reporting."""

from __future__ import annotations

import json
from dataclasses import replace
from html import escape
from pathlib import Path

import pytest
from markdown_it import MarkdownIt

from ctfshitcli.i18n import validate_catalogue_completeness
from ctfshitcli.models import ActivitySummary, CategoryStatsRow, WorkspaceStatsReport
from ctfshitcli.services.dayi_interop import DayiReportSummary
from ctfshitcli.services.reporting import (
    CSV_REPORT_COLUMNS,
    SUPPORTED_REPORT_FORMATS,
    csv_safe_cell,
    generate_local_report,
)


def _sample_stats() -> WorkspaceStatsReport:
    return WorkspaceStatsReport(
        generated_at="2026-12-17T00:00:00+00:00",
        workspace_root=Path("/tmp/demo-ws"),
        workspace_available=True,
        event_name="Ember <script>alert(1)</script> CTF",
        event_origin="https://user:pass@ctf.example.org",
        data_source="cache_and_local",
        cache_status="ok",
        cache_available=True,
        cache_is_stale=False,
        cache_is_legacy=False,
        cache_last_sync_at="2026-12-17T00:00:00+00:00",
        team_state="available",
        individual_attribution_available=False,
        total_challenges=4,
        completed_challenges=2,
        remaining_challenges=2,
        completion_pct=50.0,
        earned_points=300,
        total_points=700,
        points_pct=42.86,
        points_incomplete=False,
        local_challenges_total=2,
        local_challenges_solved=1,
        workspace_coverage_pct=50.0,
        categories=(
            CategoryStatsRow(
                category="=SUM(1,1)|Web",
                total=2,
                completed=1,
                remaining=1,
                completion_pct=50.0,
                earned_points=100,
                total_points=300,
                local_dirs_total=1,
                local_dirs_solved=1,
                source="merged",
            ),
            CategoryStatsRow(
                category="Kripto",
                total=2,
                completed=1,
                remaining=1,
                completion_pct=50.0,
                earned_points=200,
                total_points=400,
                local_dirs_total=1,
                local_dirs_solved=0,
                source="merged",
            ),
        ),
        activity=ActivitySummary(
            available=True,
            total_attempts=5,
            accepted_attempts=2,
            last_activity_at="2026-12-17T00:00:00+00:00",
            earliest_activity_at="2026-12-16T23:00:00+00:00",
            challenges_with_history=2,
            missing_timestamp_count=0,
        ),
        limitations=("Individual member attribution is not inferred from team-only or local records.",),
    )


def _sample_dayi() -> DayiReportSummary:
    return DayiReportSummary(
        schema_version=1,
        tool_name="dayi-stego-solver",
        target_name="puzzle.png",
        scan_status="completed",
        full_scan=True,
        started_at="2026-12-17T00:00:00+00:00",
        finished_at="2026-12-17T00:00:05+00:00",
        flags_found_count=1,
        artifacts_count=2,
        artifact_kinds=("embedded_text",),
        tool_results_count=1,
        tools_executed=("zsteg",),
        plugins_not_run_count=0,
        analysis_limits_count=0,
        has_retained_workspace=False,
        target_integrity_status="verified",
        target_sha256="a" * 64,
        target_size_bytes=1024,
        source_path="/tmp/report-v1.json",
    )


def test_supported_formats_and_i18n_completeness() -> None:
    assert SUPPORTED_REPORT_FORMATS == ("markdown", "json", "csv", "html")
    assert validate_catalogue_completeness() == ()


def test_markdown_report_en_and_tr_sections_and_escaping() -> None:
    stats = _sample_stats()
    md_en = generate_local_report(stats, fmt="markdown", language="en", dayi_summaries=[_sample_dayi()])
    assert "# CtfShitCli Local Workspace Report" in md_en
    assert "## Overview" in md_en
    assert "## Report Provenance" in md_en
    assert "puzzle.png" in md_en
    assert "user:pass@" not in md_en
    assert "<td>=SUM(1,1)|Web</td>" in MarkdownIt("commonmark").enable("table").render(md_en)

    md_tr = generate_local_report(stats, fmt="markdown", language="tr")
    assert "# CtfShitCli Yerel Çalışma Alanı Raporu" in md_tr
    assert "## Kategori Dağılımı" in md_tr


def test_json_report_is_language_invariant() -> None:
    stats = _sample_stats()
    en_json = json.loads(generate_local_report(stats, fmt="json", language="en", dayi_summaries=[_sample_dayi()]))
    tr_json = json.loads(generate_local_report(stats, fmt="json", language="tr", dayi_summaries=[_sample_dayi()]))
    assert en_json == tr_json
    assert en_json["schema_version"] == "1.0"
    assert en_json["report_format"] == "json"
    assert en_json["stats"]["summary"]["total_challenges"] == 4
    assert len(en_json["dayi_reports"]) == 1


@pytest.mark.parametrize(
    ("value", "visible"),
    [
        ("**Finals** and _eleme_ ~~Tur~~", "**Finals** and _eleme_ ~~Tur~~"),
        ("`[Web]` then ``[A|B]``", "`[Web]` then ``[A|B]``"),
        ("[Example](https://example.invalid/event)", "[Example](https://example.invalid/event)"),
        (
            "![Example](https://example.invalid/artwork.png) <em>sample</em>",
            "![Example](https://example.invalid/artwork.png) <em>sample</em>",
        ),
        (r"Çözüm \| **İz** &copy; &#42; & <A>", r"Çözüm \| **İz** &copy; &#42; & <A>"),
        ("İlk\r\n[İkinci]\r_Üçüncü_\nDördüncü\tTürkçe", "İlk [İkinci] _Üçüncü_ Dördüncü Türkçe"),
        ("1. Sıra", "1. Sıra"),
        ("# Başlık", "# Başlık"),
    ],
)
def test_markdown_report_renders_workspace_and_dayi_markup_as_literal_text(value: str, visible: str) -> None:
    stats = _sample_stats()
    stats = replace(
        stats,
        event_name=value,
        categories=(replace(stats.categories[0], category=value),),
        warnings=(value,),
    )
    dayi = replace(_sample_dayi(), target_name=value)
    renderer = MarkdownIt("commonmark").enable(["table", "strikethrough"])

    for lang, event_label in (("en", "Event"), ("tr", "Etkinlik")):
        markdown = generate_local_report(stats, fmt="markdown", language=lang, dayi_summaries=[dayi])
        rendered = renderer.render(markdown)
        text = escape(visible, quote=False)

        assert f"<li><strong>{event_label}</strong>: {text}</li>" in rendered
        assert f"<td>{text}</td>" in rendered
        assert rendered.count("<td") == 6
        assert f"<li>{text}</li>" in rendered
        assert f"<li>{text} (completed, flags=1, artifacts=2)</li>" in rendered
        assert all(tag not in rendered for tag in ("<em>", "<s>", "<code>", "<img", "<a ", "<ol>"))


def test_csv_report_columns_and_formula_injection_guard() -> None:
    assert csv_safe_cell("=CMD()") == "'=CMD()"
    assert csv_safe_cell("+1+1") == "'+1+1"
    assert csv_safe_cell("-2+3") == "'-2+3"
    assert csv_safe_cell("@SUM(A1)") == "'@SUM(A1)"
    csv_text = generate_local_report(_sample_stats(), fmt="csv")
    lines = csv_text.strip().splitlines()
    assert lines[0] == ",".join(CSV_REPORT_COLUMNS)
    assert lines[1].startswith("\"'=SUM(1,1)|Web\",2,1,1,50.00,100,300,1,1,merged")


def test_html_report_is_self_contained_escaped_and_no_js_or_remote_refs() -> None:
    html_out = generate_local_report(_sample_stats(), fmt="html", language="en", dayi_summaries=[_sample_dayi()])
    assert html_out.startswith("<!DOCTYPE html>")
    assert '<html lang="en">' in html_out
    assert "<script" not in html_out.lower()
    assert "http://fonts" not in html_out.lower()
    assert "https://cdn" not in html_out.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "@media print" in html_out
    assert "user:pass@" not in html_out

    html_tr = generate_local_report(_sample_stats(), fmt="html", language="tr")
    assert '<html lang="tr">' in html_tr


def test_invalid_report_format_raises() -> None:
    with pytest.raises(ValueError, match="Unsupported report format"):
        generate_local_report(_sample_stats(), fmt="pdf")


def test_reporting_preserves_warnings_and_localizes_limitations() -> None:
    from dataclasses import replace

    stats = replace(
        _sample_stats(),
        warnings=("Skipped unreadable attempts.json in Web/xss",),
    )

    js = json.loads(generate_local_report(stats, fmt="json", language="en"))
    assert js["status"] == "warning"
    assert js["warnings"] == ["Skipped unreadable attempts.json in Web/xss"]

    md_tr = generate_local_report(stats, fmt="markdown", language="tr")
    assert "## Uyarılar" in md_tr
    assert "Skipped unreadable attempts.json in Web/xss" in md_tr
    assert "bireysel üye atfı" in md_tr

    html_tr = generate_local_report(stats, fmt="html", language="tr")
    assert "<h2>Uyarılar</h2>" in html_tr
    assert "Skipped unreadable attempts.json in Web/xss" in html_tr
    assert "bireysel üye atfı" in html_tr

