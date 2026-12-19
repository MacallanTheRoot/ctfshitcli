"""Human-readable English and Turkish localization catalogue (`T6.9`).

Stdlib-only module with zero Click, Rich, Pydantic, or network dependencies.
Machine-readable JSON keys, enum values, diagnostic check IDs, CLI command/option
names, and exit codes are intentionally never translated.
"""

from __future__ import annotations

import contextlib
import contextvars
import os
import re
from typing import Any, Dict, FrozenSet, Iterator, Mapping, Optional, Tuple

SUPPORTED_LANGUAGES: Tuple[str, ...] = ("en", "tr")
DEFAULT_LANGUAGE: str = "en"
LANG_ENV_VAR: str = "CTF_LANG"

_LANGUAGE_VAR: contextvars.ContextVar[str] = contextvars.ContextVar("ctfshitcli_lang", default=DEFAULT_LANGUAGE)
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")


_EN: Dict[str, str] = {
    # Banner
    "banner.developed_by": "developed by macallantheroot",
    # Generic alerts
    "alert.error": "Error",
    "alert.success": "Success",
    "alert.info": "Info",
    "alert.warning": "Warning",
    # Config load errors
    "config.not_found_title": "Configuration Not Found",
    "config.invalid_title": "Configuration Invalid",
    "submit.explicit_id_title": "Explicit Challenge ID Required",
    "submit.explicit_id_event_mismatch": "The workspace event could not be matched to the selected --env. Verify the event and pass --id.",
    "submit.local_event_title": "Local Event Mismatch",
    "submit.local_event_mismatch": "The selected event does not match this workspace. Local submission files are preserved.",
    "submit.local_event_unverified": "The event for this standalone challenge could not be verified. Local submission files are preserved.",
    "challenge.id_required_title": "Challenge ID Required",
    "submit.invalid_id_title": "Invalid Challenge ID",
    "submit.local_challenge_title": "Local Challenge Mismatch",
    "challenge.restored_event_id_required": "Restored challenge IDs require explicit selection. Provide --id.",
    "submit.restored_event_local_preserved": "The restored challenge has no verified binding to the selected event. Local files are preserved.",
    "submit.event_binding_changed": "Skipped local updates because the challenge event binding changed.",
    "submit.inferred_target_changed": "The inferred local challenge changed. Verify the event and provide --id.",
    # Challenge tables & offline list
    "table.available_challenges": "Available Challenges",
    "table.ctf_challenges": "CTF Challenges",
    "table.col.id_hash": "#",
    "table.col.id": "ID",
    "table.col.name": "Name",
    "table.col.category": "Category",
    "table.col.points": "Pts",
    "table.col.status": "Status",
    "table.col.files": "Files",
    "table.status.solved_by_me": "Solved",
    "table.status.solved_by_team": "Team Solved",
    "table.status.unsolved": "Unsolved",
    "table.summary_grouped": "{total} challenges across {categories} categories  ·  {solved} solved{team_part}  ({remaining} remaining)",
    "table.summary_team_part": " · {team_solved} team",
    "table.category_header_meta": "{solved}/{total} solved · {earned}/{points} pts",
    "table.empty_title": "No challenges found",
    "table.empty_detail": "The challenge list is empty.",
    "offline.footer_filtered": "showing {matched} of {dataset_total} cached · {solved}/{matched} solved · {earned}/{total} pts",
    "offline.footer_all": "{solved}/{count} solved · {earned}/{total} pts",
    "offline.cache_prefix": "cache: {notes}",
    "offline.no_cache_title": "No Cache",
    "offline.no_cache_detail": "Run 'ctf sync --offline' first.",
    "offline.no_challenges_title": "No Challenges Found",
    "offline.no_challenges_empty_snapshot": "No challenges {filter_desc} (cached snapshot is empty).",
    "offline.no_challenges_empty_snapshot_plain": "No challenges (cached snapshot is empty).",
    "offline.no_challenges_filtered": "No challenges {filter_desc}.",
    "offline.no_challenges_filtered_plain": "No challenges.",
    "offline.filter_category": "in [{category}]",
    "offline.filter_search": "matching {search}",
    "offline.filter_state": "with state={state}",
    "offline.error_title": "Offline Cache Error",
    "offline.error_default": "Offline cache error",
    "offline.config_error_title": "Configuration Error",
    "offline.profile_error_title": "Profile Error",
    "offline.cache_note.synced": "synced {timestamp}",
    "offline.cache_note.stale": "stale",
    "offline.cache_note.legacy": "legacy cache (unverified event provenance)",
    "offline.cache_note.unverified_origin": "unverified event provenance",
    "offline.cache_note.team_unavailable": "team solves unavailable",
    "offline.cache_note.team_retained": "team solves retained/stale",
    # Doctor
    "doctor.title": "Local Diagnostics",
    "doctor.workspace_none": "none",
    "doctor.header_meta": "(v{app_version} | Python {python_version} | workspace: {workspace})",
    "doctor.col.check": "Check",
    "doctor.col.status": "Status",
    "doctor.col.finding": "Finding & Remediation",
    "doctor.sev.PASS": "PASS",
    "doctor.sev.WARNING": "WARNING",
    "doctor.sev.FAIL": "FAIL",
    "doctor.sev.NOT_APPLICABLE": "N/A",
    "doctor.fix_prefix": "Fix: {remediation}",
    "doctor.summary": "Summary: {pass_count} pass, {warning_count} warning, {fail_count} fail, {na_count} n/a",
    # Status
    "status.title": "Workspace Status",
    "status.label.workspace": "Workspace:",
    "status.label.event": "Event:",
    "status.label.config": "Config:",
    "status.label.current_dir": "Current Dir:",
    "status.label.local_metadata": "Local Metadata:",
    "status.label.offline_cache": "Offline Cache:",
    "status.val.not_set": "<not set>",
    "status.val.unavailable": "<unavailable>",
    "status.val.plain_unavailable": "unavailable",
    "status.val.valid": "valid",
    "status.val.invalid": "invalid",
    "status.val.unknown": "unknown",
    "status.val.fresh": "fresh",
    "status.val.stale": "stale",
    "status.val.legacy": "legacy",
    "status.val.unverified": "unverified",
    "status.local_line": "{solved}/{total} solved ({unsolved} unsolved)",
    "status.local_partial": " (partial)",
    "status.local_meta_errors": " ({count} metadata error(s))",
    "status.cache_line": "{solved}/{total} solved ({earned}/{points} pts) ({freshness}, origin: {origin})",
    "status.cache_synced": " synced {timestamp}",
    "status.table.local_categories": "Local Categories",
    "status.table.cached_categories": "Cached Categories",
    "status.col.category": "Category",
    "status.col.total": "Total",
    "status.col.solved": "Solved",
    "status.col.points": "Points",
    "status.warning_title": "Status Warning",
    "status.error_title": "Status Error",
    "status.profile_error_title": "Profile Error",
    # Profiles
    "profile.no_profiles_title": "No Profiles",
    "profile.no_profiles_detail": "No local profiles registered yet. Run 'ctf profile add <name>' inside a workspace.",
    "profile.table.title": "Local Workspace Profiles",
    "profile.col.active": "Active",
    "profile.col.name": "Name",
    "profile.col.event": "Event",
    "profile.col.workspace": "Workspace Path",
    "profile.col.status": "Status",
    "profile.status.ready": "ready",
    "profile.status.cached_suffix": " (cached)",
    "profile.status.unavailable": "unavailable",
    "profile.show.title": "Local Profile",
    "profile.show.active_tag": "(active)",
    "profile.show.label.name": "Name:",
    "profile.show.label.workspace": "Workspace:",
    "profile.show.label.valid": "Valid:",
    "profile.show.label.cache": "Cache:",
    "profile.show.label.event": "Event:",
    "profile.show.label.default_flat": "Default Flat:",
    "profile.show.label.description": "Description:",
    "profile.show.label.issues": "Issues:",
    "profile.show.val.yes": "yes",
    "profile.show.val.no": "no",
    "profile.show.val.present": "present",
    "profile.show.val.missing": "missing",
    "profile.err.registry_title": "Profile Registry Error",
    "profile.err.inspect_title": "Profile Inspection Failed",
    "profile.err.add_title": "Profile Add Failed",
    "profile.err.use_title": "Profile Selection Failed",
    "profile.err.remove_title": "Profile Removal Failed",
    "profile.ok.added_title": "Profile Added",
    "profile.ok.updated_title": "Profile Updated",
    "profile.ok.activated_title": "Active Profile Updated",
    "profile.ok.removed_title": "Profile Removed",
    "profile.ok.removed_detail": "Removed local profile '{name}' (workspace files untouched).",
    # Interactive local browser (T6.5)
    "browse.title": "Local Challenge Browser",
    "browse.subtitle": "Read-only offline cache browser · page {page}/{total_pages} · {shown} item(s)",
    "browse.col.index": "#",
    "browse.col.id": "ID",
    "browse.col.name": "Name",
    "browse.col.category": "Category",
    "browse.col.points": "Pts",
    "browse.col.status": "Status",
    "browse.col.files": "Files",
    "browse.controls_list": "Actions: [1-{max_idx}] inspect | [c] categories | [n] next | [p] prev | [q] quit",
    "browse.controls_subview": "Actions: [b/Enter] back to list | [q] quit",
    "browse.prompt": "Select action",
    "browse.detail.title": "Challenge #{id} — {name}",
    "browse.detail.category": "Category:",
    "browse.detail.points": "Points:",
    "browse.detail.status": "Status:",
    "browse.detail.team_solved": "Team Solved:",
    "browse.detail.files": "Cached Files:",
    "browse.detail.local_dir": "Local Directory:",
    "browse.detail.local_present": "{relpath} (present)",
    "browse.detail.local_id_mismatch": "{relpath} (occupied by challenge #{other_id})",
    "browse.detail.local_unverified": "{relpath} (path exists; metadata ID unverified)",
    "browse.detail.local_missing": "not scaffolded locally",
    "browse.detail.cache_origin": "Cache Origin:",
    "browse.detail.cache_synced": "Last Sync:",
    "browse.detail.cache_freshness": "Cache Freshness:",
    "browse.detail.readonly_note": "Read-only local view: no downloads, flag submissions, hints, or scripts are triggered.",
    "browse.val.yes": "yes",
    "browse.val.no": "no",
    "browse.val.unknown": "unknown",
    "browse.categories.title": "Category & Solved Summary",
    "browse.categories.col.category": "Category",
    "browse.categories.col.total": "Total",
    "browse.categories.col.solved": "Solved",
    "browse.categories.col.team": "Team",
    "browse.categories.col.remaining": "Remaining",
    "browse.categories.col.points": "Points",
    "browse.truncated_notice": "Showing first {shown} of {total} cached challenges (browser limit).",
    "browse.non_tty_title": "Interactive Terminal Required",
    "browse.non_tty_detail": "'ctf list --offline --interactive' requires an interactive TTY. Omit --interactive for non-interactive output.",
    "browse.invalid_selection": "Invalid selection '{choice}'. Enter 1-{max_idx}, c, n, p, or q.",
    "browse.invalid_subview": "Invalid selection '{choice}'. Press Enter or 'b' to go back, or 'q' to quit.",
    "browse.invalid_control": "Input rejected: control characters or overly long input are not allowed.",
    "browse.session_limit_title": "Interactive Session Ended",
    "browse.session_limit_detail": "Stopped after reaching the interactive input safety limit.",
    "browse.closed_info": "Exited local challenge browser (workspace unchanged).",
    "browse.eof_cancelled": "Interactive browser closed on EOF (workspace unchanged).",
    "browse.interrupted": "Interactive browser cancelled by user (workspace unchanged).",
    # Local TUI prototype (T7.1)
    "tui.app_title": "CtfShitCli Local TUI (Read-Only Prototype)",
    "tui.tab.overview": "Overview",
    "tui.tab.challenges": "Challenges",
    "tui.tab.profiles": "Profiles",
    "tui.tab.diagnostics": "Diagnostics",
    "tui.tab.docs": "Docs & Keys",
    "tui.tab.stats": "Stats & Reports",
    "tui.nav_bar": "[1] Overview  [2] Challenges  [3] Profiles  [4] Diagnostics  [5] Docs  [6] Stats  |  [l] EN/TR  [r] Refresh  [q] Quit",
    "tui.challenges.nav_bar": "[o] Overview  [profiles] Profiles  [d] Diagnostics  [?] Docs  [s] Stats  |  [l] EN/TR  [r] Refresh  [q] Quit",
    "tui.overview.workspace": "Workspace",
    "tui.overview.event": "Event",
    "tui.overview.origin": "Origin",
    "tui.overview.local_counts": "Local Scaffolds",
    "tui.overview.cache_counts": "Offline Cache",
    "tui.overview.progress": "Solve Progress",
    "tui.overview.counts_fmt": "{solved}/{total} solved ({points} pts)",
    "tui.overview.progress_fmt": "{pct}% · {earned}/{total} pts",
    "tui.overview.categories": "Category Breakdown",
    "tui.challenges.filter_bar": "Filter: {state}  |  Search: {search}  |  Page {page}/{total_pages} ({total} matching)",
    "tui.challenges.filter_all": "all",
    "tui.challenges.filter_unsolved": "unsolved",
    "tui.challenges.filter_solved": "solved",
    "tui.challenges.search_none": "<none>",
    "tui.challenges.controls": "Actions: [1-{max_idx}] row detail takes priority | [/] search | [f] filter | [n] next | [p] previous page (Profiles on first page)",
    "tui.challenges.search_prompt": "Literal search (empty clears)",
    "tui.challenges.invalid_search": "Invalid search query: {error}",
    "tui.challenges.input_rejected": "The search contains unsupported characters or exceeds the input limit.",
    "tui.profiles.title": "Registered Local Profiles",
    "tui.profiles.empty": "No local profiles registered.",
    "tui.profiles.col.name": "Profile",
    "tui.profiles.col.active": "Active",
    "tui.profiles.col.workspace": "Workspace",
    "tui.profiles.col.status": "Status",
    "tui.profiles.col.flat": "Flat",
    "tui.diagnostics.title": "Local Environment Diagnostics",
    "tui.docs.title": "Offline Command & Keyboard Reference",
    "tui.docs.commands_heading": "Core Read-Only & Offline Commands",
    "tui.docs.cmd.doctor": "Local environment & workspace diagnostics",
    "tui.docs.cmd.status": "Local scaffolds vs offline cache summary",
    "tui.docs.cmd.list": "Offline challenge listing & search",
    "tui.docs.cmd.interactive": "Interactive local challenge browser",
    "tui.docs.cmd.profile": "Local workspace profile management",
    "tui.docs.cmd.stats": "Local workspace & team statistics",
    "tui.docs.cmd.report": "Generate Markdown/JSON/CSV/HTML local report",
    "tui.docs.cmd.portability": "Positive-inclusion workspace bundle export & import",
    "tui.docs.cmd.dayi": "Read-only DayiStegoSolver report-v1.json summary",
    "tui.docs.keys_heading": "TUI Keyboard Shortcuts",
    "tui.docs.keys_tabs": "1/o Overview | 2/c Challenges | 3/p/profiles Profiles | 4/d Diagnostics | 5/? Docs | 6/s Stats. In Challenges, row numbers take priority and p goes back a page when available. Use profiles to open Profiles from any page.",
    "tui.docs.keys_actions": "/ Search (Challenges) | f Cycle filter | n/p Next/Prev | l EN/TR | r Refresh | q Quit",
    "tui.prompt": "TUI command",
    "tui.non_tty_title": "Interactive Terminal Required",
    "tui.non_tty_detail": "Interactive local TUI requires a TTY. Pass --snapshot for non-interactive rendering.",
    "tui.closed": "Exited local TUI (workspace unchanged).",
    "tui.eof": "Local TUI closed on EOF (workspace unchanged).",
    "tui.interrupted": "Local TUI cancelled by user (workspace unchanged).",
    "tui.limit_title": "TUI Session Ended",
    "tui.limit_detail": "Stopped after reaching the interactive session safety limit.",
    "tui.invalid_cmd": "Unknown TUI command '{choice}'. Use 1-6, o/c/d/?/s (or p outside Challenges), /, f, n, p, l, r, or q.",
    "tui.readonly_footer": "Read-only offline view: no network calls, submissions, or workspace writes.",
    "stats.title": "Local Workspace & Team Statistics",
    "stats.label.event": "Event",
    "stats.label.source": "Data Source",
    "stats.label.completion": "Completion",
    "stats.label.points": "Points",
    "stats.label.coverage": "Workspace Coverage",
    "stats.label.activity": "Local Activity",
    "stats.label.attribution": "Attribution",
    "stats.val.unavailable": "Unavailable",
    "stats.val.team_only": "Team/aggregate only (individual attribution not inferred)",
    "stats.val.no_activity": "No local submission history",
    "stats.table.categories": "Category Statistics",
    "stats.col.category": "Category",
    "stats.col.completed": "Done",
    "stats.col.remaining": "Left",
    "stats.col.pct": "Pct",
    "stats.col.points": "Points",
    "stats.col.local": "Local",
    "stats.limitations_title": "Data Limitations",
    "stats.lim.profile_failed": "Profile lookup failed.",
    "stats.lim.attribution": "Individual member attribution is not inferred from team-only or local records.",
    "stats.lim.cache_stale": "Offline cache is stale; counts reflect the last local snapshot.",
    "stats.lim.cache_legacy": "Offline cache uses a legacy schema without verified event provenance.",
    "stats.lim.points_incomplete": "Some cached challenges omit point values; point totals may be incomplete.",
    "stats.lim.local_only": "Offline cache unavailable; statistics are derived solely from local .challenge.json directories.",
    "stats.lim.unavailable": "Neither an offline cache nor local challenge directories were found.",
    "stats.lim.missing_category": "{count} cached challenge(s) lacked a category and were grouped under Uncategorized.",
    "stats.lim.duplicate_records": "{count} duplicate challenge record(s) observed in local snapshot.",
    "stats.warning_title": "Statistics Warning",
    "stats.error_title": "Statistics Error",
    "stats.event_mismatch_error": "The selected --env belongs to a different event than this workspace.",
    "portability.export_title": "Workspace Export",
    "portability.export_ok": "Exported {count} file(s) ({bytes} bytes) to {path}.",
    "portability.export_dry_run_ok": "Dry run: {count} file(s) ({bytes} bytes) would be exported to {path}.",
    "portability.export_error_title": "Export Error",
    "portability.documentation_warning": "Known patterns and workspace secrets were masked. Inspect included metadata and Markdown before sharing the bundle.",
    "portability.import_title": "Workspace Import",
    "portability.import_ok": "Imported {count} file(s) into {dest}.",
    "portability.import_dry_run_ok": "Dry run: {count} file(s) validated for import into {dest}.",
    "portability.import_error_title": "Import Error",
    "report.title": "CtfShitCli Local Workspace Report",
    "report.sec.overview": "Overview",
    "report.sec.completion": "Completion Summary",
    "report.sec.points": "Point Statistics",
    "report.sec.categories": "Category Breakdown",
    "report.sec.workspace": "Workspace Organization",
    "report.sec.freshness": "Data Freshness",
    "report.sec.activity": "Available Activity Timeline",
    "report.sec.limitations": "Data Limitations",
    "report.sec.warnings": "Warnings",
    "report.sec.provenance": "Report Provenance",
    "report.lbl.event": "Event",
    "report.lbl.origin": "Origin",
    "report.lbl.generated_at": "Generated At",
    "report.lbl.completion": "Completion",
    "report.lbl.remaining": "Remaining",
    "report.lbl.attribution": "Attribution",
    "report.lbl.points": "Points",
    "report.lbl.points_incomplete": "Incomplete Points Data",
    "report.lbl.workspace_root": "Workspace Root",
    "report.lbl.coverage": "Workspace Coverage",
    "report.lbl.data_source": "Data Source",
    "report.lbl.cache_status": "Cache Status",
    "report.lbl.last_sync": "Last Sync",
    "report.lbl.attempts": "Submission Attempts",
    "report.lbl.earliest": "Earliest Activity",
    "report.lbl.latest": "Latest Activity",
    "report.lbl.dayi_reports": "DayiStegoSolver Reports",
    "report.val.unavailable": "Unavailable",
    "report.val.none": "None",
    "report.error_title": "Report Error",
    "report.protected_env_output": "Refusing to overwrite environment file: {path}",
    "tui.stats.title": "Local Statistics & Report Preview",
    "tui.stats.preview_title": "Markdown Report Preview",
    "tui.stats.dayi_title": "DayiStegoSolver Compatibility (T7.4)",
}


_TR: Dict[str, str] = {
    # Banner
    "banner.developed_by": "geliştirici: macallantheroot",
    # Generic alerts
    "alert.error": "Hata",
    "alert.success": "Başarılı",
    "alert.info": "Bilgi",
    "alert.warning": "Uyarı",
    # Config load errors
    "config.not_found_title": "Yapılandırma Bulunamadı",
    "config.invalid_title": "Geçersiz Yapılandırma",
    "submit.explicit_id_title": "Soru Kimliği Açıkça Belirtilmeli",
    "submit.explicit_id_event_mismatch": "Çalışma alanı etkinliği seçilen --env ile eşleştirilemedi. Etkinliği doğrulayın ve --id kullanın.",
    "submit.local_event_title": "Yerel Etkinlik Uyuşmazlığı",
    "submit.local_event_mismatch": "Seçilen etkinlik çalışma alanıyla eşleşmiyor. Yerel gönderim dosyaları korunur.",
    "submit.local_event_unverified": "Bu bağımsız sorunun etkinliği doğrulanamadı. Yerel gönderim dosyaları korunur.",
    "challenge.id_required_title": "Soru Kimliği Gerekli",
    "submit.invalid_id_title": "Geçersiz Soru Kimliği",
    "submit.local_challenge_title": "Yerel Soru Uyuşmazlığı",
    "challenge.restored_event_id_required": "İçe aktarılan sorunun kimliği açıkça seçilmelidir. --id kullanın.",
    "submit.restored_event_local_preserved": "İçe aktarılan sorunun seçilen etkinlikle bağı doğrulanamadı. Yerel dosyalar korunur.",
    "submit.event_binding_changed": "Sorunun etkinlik bağı değiştiği için yerel kayıtlar güncellenmedi.",
    "submit.inferred_target_changed": "Otomatik seçilen yerel soru değişti. Etkinliği doğrulayın ve --id kullanın.",
    # Challenge tables & offline list
    "table.available_challenges": "Mevcut Sorular",
    "table.ctf_challenges": "CTF Soruları",
    "table.col.id_hash": "#",
    "table.col.id": "ID",
    "table.col.name": "Ad",
    "table.col.category": "Kategori",
    "table.col.points": "Puan",
    "table.col.status": "Durum",
    "table.col.files": "Dosya",
    "table.status.solved_by_me": "Siz Çözdünüz",
    "table.status.solved_by_team": "Takım Çözdü",
    "table.status.unsolved": "Çözülmedi",
    "table.summary_grouped": "{categories} kategoride toplam {total} soru  ·  {solved} çözüldü{team_part}  ({remaining} kalan)",
    "table.summary_team_part": " · {team_solved} takım",
    "table.category_header_meta": "{solved}/{total} çözüldü · {earned}/{points} puan",
    "table.empty_title": "Soru bulunamadı",
    "table.empty_detail": "Soru listesi boş.",
    "offline.footer_filtered": "önbellekteki {dataset_total} sorudan {matched} tanesi gösteriliyor · {solved}/{matched} çözüldü · {earned}/{total} puan",
    "offline.footer_all": "{solved}/{count} çözüldü · {earned}/{total} puan",
    "offline.cache_prefix": "önbellek: {notes}",
    "offline.no_cache_title": "Önbellek Yok",
    "offline.no_cache_detail": "Önce 'ctf sync --offline' komutunu çalıştırın.",
    "offline.no_challenges_title": "Soru Bulunamadı",
    "offline.no_challenges_empty_snapshot": "{filter_desc} için soru yok (önbellek anlık görüntüsü boş).",
    "offline.no_challenges_empty_snapshot_plain": "Hiç soru yok (önbellek anlık görüntüsü boş).",
    "offline.no_challenges_filtered": "{filter_desc} için soru bulunamadı.",
    "offline.no_challenges_filtered_plain": "Hiç soru bulunamadı.",
    "offline.filter_category": "[{category}] kategorisinde",
    "offline.filter_search": "{search} ile eşleşen",
    "offline.filter_state": "durum={state} olan",
    "offline.error_title": "Çevrimdışı Önbellek Hatası",
    "offline.error_default": "Çevrimdışı önbellek hatası",
    "offline.config_error_title": "Yapılandırma Hatası",
    "offline.profile_error_title": "Profil Hatası",
    "offline.cache_note.synced": "senkronizasyon: {timestamp}",
    "offline.cache_note.stale": "eski",
    "offline.cache_note.legacy": "eski biçim önbellek (doğrulanmamış etkinlik kaynağı)",
    "offline.cache_note.unverified_origin": "doğrulanmamış etkinlik kaynağı",
    "offline.cache_note.team_unavailable": "takım çözümleri kullanılamıyor",
    "offline.cache_note.team_retained": "takım çözümleri önceki senkronizasyondan korundu",
    # Doctor
    "doctor.title": "Yerel Tanılama",
    "doctor.workspace_none": "yok",
    "doctor.header_meta": "(v{app_version} | Python {python_version} | çalışma alanı: {workspace})",
    "doctor.col.check": "Kontrol",
    "doctor.col.status": "Durum",
    "doctor.col.finding": "Bulgu ve Çözüm",
    "doctor.sev.PASS": "GEÇTİ",
    "doctor.sev.WARNING": "UYARI",
    "doctor.sev.FAIL": "HATA",
    "doctor.sev.NOT_APPLICABLE": "YOK",
    "doctor.fix_prefix": "Çözüm: {remediation}",
    "doctor.summary": "Özet: {pass_count} geçti, {warning_count} uyarı, {fail_count} hata, {na_count} uygulanamaz",
    # Status
    "status.title": "Çalışma Alanı Durumu",
    "status.label.workspace": "Çalışma Alanı:",
    "status.label.event": "Etkinlik:",
    "status.label.config": "Yapılandırma:",
    "status.label.current_dir": "Geçerli Dizin:",
    "status.label.local_metadata": "Yerel Üstveri:",
    "status.label.offline_cache": "Çevrimdışı Önbellek:",
    "status.val.not_set": "<ayarlanmadı>",
    "status.val.unavailable": "<kullanılamıyor>",
    "status.val.plain_unavailable": "kullanılamıyor",
    "status.val.valid": "geçerli",
    "status.val.invalid": "geçersiz",
    "status.val.unknown": "bilinmiyor",
    "status.val.fresh": "güncel",
    "status.val.stale": "eski",
    "status.val.legacy": "eski biçim",
    "status.val.unverified": "doğrulanmamış",
    "status.local_line": "{solved}/{total} çözüldü ({unsolved} çözülmedi)",
    "status.local_partial": " (kısmi)",
    "status.local_meta_errors": " ({count} üstveri hatası)",
    "status.cache_line": "{solved}/{total} çözüldü ({earned}/{points} puan) ({freshness}, kaynak: {origin})",
    "status.cache_synced": " senkronizasyon {timestamp}",
    "status.table.local_categories": "Yerel Kategoriler",
    "status.table.cached_categories": "Önbellekteki Kategoriler",
    "status.col.category": "Kategori",
    "status.col.total": "Toplam",
    "status.col.solved": "Çözülen",
    "status.col.points": "Puan",
    "status.warning_title": "Durum Uyarısı",
    "status.error_title": "Durum Hatası",
    "status.profile_error_title": "Profil Hatası",
    # Profiles
    "profile.no_profiles_title": "Profil Yok",
    "profile.no_profiles_detail": "Henüz kayıtlı yerel profil yok. Bir çalışma alanı içinde 'ctf profile add <ad>' komutunu çalıştırın.",
    "profile.table.title": "Yerel Çalışma Alanı Profilleri",
    "profile.col.active": "Etkin",
    "profile.col.name": "Ad",
    "profile.col.event": "Etkinlik",
    "profile.col.workspace": "Çalışma Alanı Yolu",
    "profile.col.status": "Durum",
    "profile.status.ready": "hazır",
    "profile.status.cached_suffix": " (önbellekli)",
    "profile.status.unavailable": "kullanılamıyor",
    "profile.show.title": "Yerel Profil",
    "profile.show.active_tag": "(etkin)",
    "profile.show.label.name": "Ad:",
    "profile.show.label.workspace": "Çalışma Alanı:",
    "profile.show.label.valid": "Geçerli:",
    "profile.show.label.cache": "Önbellek:",
    "profile.show.label.event": "Etkinlik:",
    "profile.show.label.default_flat": "Varsayılan Düz:",
    "profile.show.label.description": "Açıklama:",
    "profile.show.label.issues": "Sorunlar:",
    "profile.show.val.yes": "evet",
    "profile.show.val.no": "hayır",
    "profile.show.val.present": "mevcut",
    "profile.show.val.missing": "eksik",
    "profile.err.registry_title": "Profil Kayıt Hatası",
    "profile.err.inspect_title": "Profil İnceleme Hatası",
    "profile.err.add_title": "Profil Ekleme Hatası",
    "profile.err.use_title": "Profil Seçim Hatası",
    "profile.err.remove_title": "Profil Silme Hatası",
    "profile.ok.added_title": "Profil Eklendi",
    "profile.ok.updated_title": "Profil Güncellendi",
    "profile.ok.activated_title": "Etkin Profil Güncellendi",
    "profile.ok.removed_title": "Profil Kaldırıldı",
    "profile.ok.removed_detail": "Yerel '{name}' profili kaldırıldı (çalışma alanı dosyalarına dokunulmadı).",
    # Interactive local browser (T6.5)
    "browse.title": "Yerel Soru Tarayıcısı",
    "browse.subtitle": "Salt okunur çevrimdışı önbellek · sayfa {page}/{total_pages} · {shown} kayıt",
    "browse.col.index": "#",
    "browse.col.id": "ID",
    "browse.col.name": "Ad",
    "browse.col.category": "Kategori",
    "browse.col.points": "Puan",
    "browse.col.status": "Durum",
    "browse.col.files": "Dosya",
    "browse.controls_list": "İşlemler: [1-{max_idx}] incele | [c] kategoriler | [n] sonraki | [p] önceki | [q] çıkış",
    "browse.controls_subview": "İşlemler: [b/Enter] listeye dön | [q] çıkış",
    "browse.prompt": "Seçiminiz",
    "browse.detail.title": "Soru #{id} — {name}",
    "browse.detail.category": "Kategori:",
    "browse.detail.points": "Puan:",
    "browse.detail.status": "Durum:",
    "browse.detail.team_solved": "Takım Çözdü:",
    "browse.detail.files": "Önbellekteki Dosya:",
    "browse.detail.local_dir": "Yerel Dizin:",
    "browse.detail.local_present": "{relpath} (mevcut)",
    "browse.detail.local_id_mismatch": "{relpath} (#{other_id} numaralı soru tarafından kullanılıyor)",
    "browse.detail.local_unverified": "{relpath} (dizin mevcut; üstveri ID doğrulanamadı)",
    "browse.detail.local_missing": "yerelde oluşturulmamış",
    "browse.detail.cache_origin": "Önbellek Kaynağı:",
    "browse.detail.cache_synced": "Son Senkronizasyon:",
    "browse.detail.cache_freshness": "Önbellek Durumu:",
    "browse.detail.readonly_note": "Salt okunur yerel görünüm: dosya indirme, bayrak gönderimi, ipucu veya betik çalıştırılmaz.",
    "browse.val.yes": "evet",
    "browse.val.no": "hayır",
    "browse.val.unknown": "bilinmiyor",
    "browse.categories.title": "Kategori ve Çözüm Özeti",
    "browse.categories.col.category": "Kategori",
    "browse.categories.col.total": "Toplam",
    "browse.categories.col.solved": "Çözülen",
    "browse.categories.col.team": "Takım",
    "browse.categories.col.remaining": "Kalan",
    "browse.categories.col.points": "Puan",
    "browse.truncated_notice": "Önbellekteki {total} sorunun ilk {shown} tanesi gösteriliyor (tarayıcı sınırı).",
    "browse.non_tty_title": "Etkileşimli Terminal Gerekli",
    "browse.non_tty_detail": "'ctf list --offline --interactive' komutu etkileşimli bir TTY gerektirir. Etkileşimsiz çıktı için --interactive kullanmayın.",
    "browse.invalid_selection": "Geçersiz seçim '{choice}'. 1-{max_idx}, c, n, p veya q girin.",
    "browse.invalid_subview": "Geçersiz seçim '{choice}'. Geri dönmek için Enter veya 'b', çıkmak için 'q' girin.",
    "browse.invalid_control": "Girdi reddedildi: denetim karakterleri veya aşırı uzun girdiler kabul edilmez.",
    "browse.session_limit_title": "Etkileşimli Oturum Sonlandırıldı",
    "browse.session_limit_detail": "Etkileşimli girdi güvenlik sınırına ulaşıldığı için oturum kapatıldı.",
    "browse.closed_info": "Yerel soru tarayıcısından çıkıldı (çalışma alanı değiştirilmedi).",
    "browse.eof_cancelled": "Etkileşimli tarayıcı EOF ile kapatıldı (çalışma alanı değiştirilmedi).",
    "browse.interrupted": "Etkileşimli tarayıcı kullanıcı tarafından iptal edildi (çalışma alanı değiştirilmedi).",
    # Local TUI prototype (T7.1)
    "tui.app_title": "CtfShitCli Yerel TUI (Salt Okunur Prototip)",
    "tui.tab.overview": "Genel Bakış",
    "tui.tab.challenges": "Sorular",
    "tui.tab.profiles": "Profiller",
    "tui.tab.diagnostics": "Tanılama",
    "tui.tab.docs": "Belgeler",
    "tui.tab.stats": "İstatistik ve Rapor",
    "tui.nav_bar": "[1] Genel  [2] Sorular  [3] Profiller  [4] Tanılama  [5] Belgeler  [6] İstatistik  |  [l] EN/TR  [r] Yenile  [q] Çıkış",
    "tui.challenges.nav_bar": "[o] Genel  [profiles] Profiller  [d] Tanılama  [?] Belgeler  [s] İstatistik  |  [l] EN/TR  [r] Yenile  [q] Çıkış",
    "tui.overview.workspace": "Çalışma Alanı",
    "tui.overview.event": "Etkinlik",
    "tui.overview.origin": "Kaynak",
    "tui.overview.local_counts": "Yerel Dizinler",
    "tui.overview.cache_counts": "Çevrimdışı Önbellek",
    "tui.overview.progress": "Çözüm İlerlemesi",
    "tui.overview.counts_fmt": "{solved}/{total} çözüldü ({points} puan)",
    "tui.overview.progress_fmt": "%{pct} · {earned}/{total} puan",
    "tui.overview.categories": "Kategori Dağılımı",
    "tui.challenges.filter_bar": "Filtre: {state}  |  Arama: {search}  |  Sayfa {page}/{total_pages} ({total} eşleşme)",
    "tui.challenges.filter_all": "tümü",
    "tui.challenges.filter_unsolved": "çözülmedi",
    "tui.challenges.filter_solved": "çözüldü",
    "tui.challenges.search_none": "<yok>",
    "tui.challenges.controls": "İşlemler: [1-{max_idx}] satır ayrıntısı öncelikli | [/] ara | [f] filtre | [n] sonraki | [p] önceki sayfa (ilk sayfada Profiller)",
    "tui.challenges.search_prompt": "Metin araması (boş bırakılırsa temizlenir)",
    "tui.challenges.invalid_search": "Geçersiz arama sorgusu: {error}",
    "tui.challenges.input_rejected": "Arama desteklenmeyen karakterler içeriyor veya giriş sınırını aşıyor.",
    "tui.profiles.title": "Kayıtlı Yerel Profiller",
    "tui.profiles.empty": "Kayıtlı yerel profil bulunmuyor.",
    "tui.profiles.col.name": "Profil",
    "tui.profiles.col.active": "Etkin",
    "tui.profiles.col.workspace": "Çalışma Alanı",
    "tui.profiles.col.status": "Durum",
    "tui.profiles.col.flat": "Düz",
    "tui.diagnostics.title": "Yerel Ortam Tanılaması",
    "tui.docs.title": "Çevrimdışı Komut ve Kısayol Başvurusu",
    "tui.docs.commands_heading": "Temel Salt Okunur ve Çevrimdışı Komutlar",
    "tui.docs.cmd.doctor": "Yerel ortam ve çalışma alanı tanılaması",
    "tui.docs.cmd.status": "Yerel dizinler ve çevrimdışı önbellek özeti",
    "tui.docs.cmd.list": "Çevrimdışı soru listeleme ve arama",
    "tui.docs.cmd.interactive": "Etkileşimli yerel soru tarayıcısı",
    "tui.docs.cmd.profile": "Yerel çalışma alanı profil yönetimi",
    "tui.docs.cmd.stats": "Yerel çalışma alanı ve takım istatistikleri",
    "tui.docs.cmd.report": "Markdown/JSON/CSV/HTML yerel rapor oluştur",
    "tui.docs.cmd.portability": "Pozitif kapsamlı çalışma alanı dışa/içe aktarımı",
    "tui.docs.cmd.dayi": "Salt okunur DayiStegoSolver report-v1.json özeti",
    "tui.docs.keys_heading": "TUI Klavye Kısayolları",
    "tui.docs.keys_tabs": "1/o Genel Bakış | 2/c Sorular | 3/p/profiles Profiller | 4/d Tanılama | 5/? Belgeler | 6/s İstatistik. Sorular sekmesinde satır numaraları önceliklidir ve p varsa önceki sayfaya gider. Her sayfadan Profiller için profiles kullanın.",
    "tui.docs.keys_actions": "/ Ara (Sorular) | f Filtre değiştir | n/p Sonraki/Önceki | l EN/TR | r Yenile | q Çıkış",
    "tui.prompt": "TUI komutu",
    "tui.non_tty_title": "Etkileşimli Terminal Gerekli",
    "tui.non_tty_detail": "Etkileşimli yerel TUI için TTY gereklidir. Etkileşimsiz çıktı için --snapshot kullanın.",
    "tui.closed": "Yerel TUI oturumundan çıkıldı (çalışma alanı değiştirilmedi).",
    "tui.eof": "Yerel TUI EOF ile kapatıldı (çalışma alanı değiştirilmedi).",
    "tui.interrupted": "Yerel TUI kullanıcı tarafından iptal edildi (çalışma alanı değiştirilmedi).",
    "tui.limit_title": "TUI Oturumu Sonlandırıldı",
    "tui.limit_detail": "Etkileşimli oturum güvenlik sınırına ulaşıldığı için durduruldu.",
    "tui.invalid_cmd": "Bilinmeyen TUI komutu '{choice}'. 1-6, o/c/d/?/s (veya Sorular dışında p), /, f, n, p, l, r veya q girin.",
    "tui.readonly_footer": "Salt okunur çevrimdışı görünüm: ağ isteği, gönderim veya çalışma alanı yazımı yapılmaz.",
    "stats.title": "Yerel Çalışma Alanı ve Takım İstatistikleri",
    "stats.label.event": "Etkinlik",
    "stats.label.source": "Veri Kaynağı",
    "stats.label.completion": "Tamamlama",
    "stats.label.points": "Puanlar",
    "stats.label.coverage": "Çalışma Alanı Kapsamı",
    "stats.label.activity": "Yerel Etkinlik",
    "stats.label.attribution": "Atıf",
    "stats.val.unavailable": "Kullanılamıyor",
    "stats.val.team_only": "Yalnızca takım/toplu veri (bireysel atıf çıkarılmaz)",
    "stats.val.no_activity": "Yerel gönderim geçmişi yok",
    "stats.table.categories": "Kategori İstatistikleri",
    "stats.col.category": "Kategori",
    "stats.col.completed": "Tamamlanan",
    "stats.col.remaining": "Kalan",
    "stats.col.pct": "Oran",
    "stats.col.points": "Puan",
    "stats.col.local": "Yerel",
    "stats.limitations_title": "Veri Kısıtları",
    "stats.lim.profile_failed": "Profil araması başarısız oldu.",
    "stats.lim.attribution": "Yalnızca takım veya yerel kayıtlardan bireysel üye atfı çıkarılmaz.",
    "stats.lim.cache_stale": "Çevrimdışı önbellek bayat; sayımlar son yerel anlık görüntüyü yansıtır.",
    "stats.lim.cache_legacy": "Çevrimdışı önbellek doğrulanmış etkinlik kaynağı olmayan eski bir şema kullanıyor.",
    "stats.lim.points_incomplete": "Bazı önbellek sorularında puan değeri eksik; puan toplamları eksik olabilir.",
    "stats.lim.local_only": "Çevrimdışı önbellek yok; istatistikler yalnızca yerel .challenge.json dizinlerinden üretildi.",
    "stats.lim.unavailable": "Ne çevrimdışı önbellek ne de yerel soru dizini bulundu.",
    "stats.lim.missing_category": "{count} önbellek sorusunun kategorisi yoktu ve Uncategorized altında gruplandı.",
    "stats.lim.duplicate_records": "Yerel anlık görüntüde {count} yinelenen soru kaydı gözlendi.",
    "stats.warning_title": "İstatistik Uyarısı",
    "stats.error_title": "İstatistik Hatası",
    "stats.event_mismatch_error": "Seçilen --env bu çalışma alanından farklı bir etkinliğe ait.",
    "portability.export_title": "Çalışma Alanı Dışa Aktarımı",
    "portability.export_ok": "{count} dosya ({bytes} bayt) {path} konumuna dışa aktarıldı.",
    "portability.export_dry_run_ok": "Deneme çalıştırması: {count} dosya ({bytes} bayt) {path} konumuna aktarılacak.",
    "portability.export_error_title": "Dışa Aktarım Hatası",
    "portability.documentation_warning": "Bilinen kalıplar ve çalışma alanı sırları maskelendi. Paketi paylaşmadan önce dahil edilen üstverileri ve Markdown dosyalarını inceleyin.",
    "portability.import_title": "Çalışma Alanı İçe Aktarımı",
    "portability.import_ok": "{count} dosya {dest} konumuna içe aktarıldı.",
    "portability.import_dry_run_ok": "Deneme çalıştırması: {count} dosya {dest} konumu için doğrulandı.",
    "portability.import_error_title": "İçe Aktarım Hatası",
    "report.title": "CtfShitCli Yerel Çalışma Alanı Raporu",
    "report.sec.overview": "Genel Bakış",
    "report.sec.completion": "Tamamlama Özeti",
    "report.sec.points": "Puan İstatistikleri",
    "report.sec.categories": "Kategori Dağılımı",
    "report.sec.workspace": "Çalışma Alanı Düzeni",
    "report.sec.freshness": "Veri Güncelliği",
    "report.sec.activity": "Mevcut Etkinlik Zaman Çizelgesi",
    "report.sec.limitations": "Veri Kısıtları",
    "report.sec.warnings": "Uyarılar",
    "report.sec.provenance": "Rapor Kaynağı",
    "report.lbl.event": "Etkinlik",
    "report.lbl.origin": "Kaynak URL",
    "report.lbl.generated_at": "Oluşturulma Zamanı",
    "report.lbl.completion": "Tamamlama",
    "report.lbl.remaining": "Kalan",
    "report.lbl.attribution": "Atıf",
    "report.lbl.points": "Puanlar",
    "report.lbl.points_incomplete": "Eksik Puan Verisi",
    "report.lbl.workspace_root": "Çalışma Alanı Kökü",
    "report.lbl.coverage": "Çalışma Alanı Kapsamı",
    "report.lbl.data_source": "Veri Kaynağı",
    "report.lbl.cache_status": "Önbellek Durumu",
    "report.lbl.last_sync": "Son Eşitleme",
    "report.lbl.attempts": "Gönderim Denemeleri",
    "report.lbl.earliest": "İlk Etkinlik",
    "report.lbl.latest": "Son Etkinlik",
    "report.lbl.dayi_reports": "DayiStegoSolver Raporları",
    "report.val.unavailable": "Kullanılamıyor",
    "report.val.none": "Yok",
    "report.error_title": "Rapor Hatası",
    "report.protected_env_output": "Ortam dosyasının üzerine yazılamaz: {path}",
    "tui.stats.title": "Yerel İstatistikler ve Rapor Önizlemesi",
    "tui.stats.preview_title": "Markdown Rapor Önizlemesi",
    "tui.stats.dayi_title": "DayiStegoSolver Uyumluluğu (T7.4)",
}


CATALOGUES: Dict[str, Dict[str, str]] = {
    "en": _EN,
    "tr": _TR,
}


def normalize_language(raw: Optional[str]) -> Optional[str]:
    """Normalize a raw language code ('en'/'tr', case-insensitive) or return None if invalid."""
    if raw is None or not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    if cleaned in SUPPORTED_LANGUAGES:
        return cleaned
    return None


def resolve_language(
    cli_lang: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Resolve display language with explicit precedence: `--lang` > `CTF_LANG` > `'en'`.

    Never infers language from ambient `LANG`/`LC_ALL` or workspace data.
    """
    if cli_lang is not None:
        norm = normalize_language(cli_lang)
        if norm is None:
            raise ValueError(f"Unsupported language {cli_lang!r}; expected one of {SUPPORTED_LANGUAGES}.")
        return norm

    env_map = os.environ if env is None else env
    raw_env = env_map.get(LANG_ENV_VAR)
    norm_env = normalize_language(raw_env)
    if norm_env is not None:
        return norm_env

    return DEFAULT_LANGUAGE


def get_language() -> str:
    """Return the active display language for the current execution context."""
    return _LANGUAGE_VAR.get()


def set_language(lang: str) -> contextvars.Token[str]:
    """Set the active display language in the current ContextVar and return its reset token."""
    norm = normalize_language(lang)
    if norm is None:
        raise ValueError(f"Unsupported language {lang!r}; expected one of {SUPPORTED_LANGUAGES}.")
    return _LANGUAGE_VAR.set(norm)


def reset_language(token: contextvars.Token[str]) -> None:
    """Reset the active display language using a ContextVar token."""
    _LANGUAGE_VAR.reset(token)


@contextlib.contextmanager
def language_context(lang: Optional[str]) -> Iterator[str]:
    """Temporarily activate a resolved display language for the duration of a block."""
    resolved = resolve_language(lang) if lang is not None else get_language()
    token = set_language(resolved)
    try:
        yield resolved
    finally:
        reset_language(token)


def t(key: str, *, lang: Optional[str] = None, **kwargs: Any) -> str:
    """Translate `key` using `lang` (or active context), falling back to `'en'` then `key`."""
    active_lang = normalize_language(lang) if lang is not None else get_language()
    if active_lang is None:
        active_lang = DEFAULT_LANGUAGE

    template = CATALOGUES.get(active_lang, _EN).get(key)
    if template is None:
        template = _EN.get(key, key)

    if not kwargs:
        return template
    try:
        return template.format(**kwargs)
    except (KeyError, ValueError, IndexError):
        en_template = _EN.get(key, key)
        try:
            return en_template.format(**kwargs)
        except (KeyError, ValueError, IndexError):
            return en_template


def _extract_placeholders(template: str) -> FrozenSet[str]:
    return frozenset(_PLACEHOLDER_RE.findall(template))


def validate_catalogue_completeness() -> Tuple[str, ...]:
    """Verify exact EN/TR key parity, non-empty values, and matching format placeholders."""
    issues: list[str] = []
    en_keys = set(_EN.keys())
    tr_keys = set(_TR.keys())

    for missing in sorted(en_keys - tr_keys):
        issues.append(f"Missing Turkish translation for key {missing!r}")
    for extra in sorted(tr_keys - en_keys):
        issues.append(f"Unexpected Turkish-only key {extra!r}")

    for key in sorted(en_keys & tr_keys):
        en_val = _EN[key]
        tr_val = _TR[key]
        if not isinstance(en_val, str) or not en_val.strip():
            issues.append(f"Empty English value for key {key!r}")
        if not isinstance(tr_val, str) or not tr_val.strip():
            issues.append(f"Empty Turkish value for key {key!r}")
        en_ph = _extract_placeholders(en_val)
        tr_ph = _extract_placeholders(tr_val)
        if en_ph != tr_ph:
            issues.append(f"Placeholder mismatch for key {key!r}: en={sorted(en_ph)} vs tr={sorted(tr_ph)}")

    return tuple(issues)
