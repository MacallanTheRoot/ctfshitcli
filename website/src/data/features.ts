import type { Locale } from "./i18n";

export interface FeatureSpec {
  id: string;
  tag: Record<Locale, string>;
  title: Record<Locale, string>;
  summary: Record<Locale, string>;
  moduleRef: string;
  commandSnippet: string;
  docSlug: string;
}

export const FEATURES: FeatureSpec[] = [
  {
    id: "workspace-scaffolding",
    tag: { en: "WORKSPACE", tr: "ÇALIŞMA ALANI" },
    title: {
      en: "Organize challenge files",
      tr: "Görev dosyalarını düzenleyin",
    },
    summary: {
      en: "ctf init writes .ctf_config.json with 0o600 POSIX permissions and initializes SQLite storage. ctf add generates category/challenge folders containing challenge.txt and .challenge.json inside strict path-traversal containment.",
      tr: "ctf init, 0o600 POSIX izinleriyle .ctf_config.json dosyasını ve SQLite depolamasını başlatır. ctf add, sıkı yol aşımı koruması içinde challenge.txt ve .challenge.json dosyalarını üretir.",
    },
    moduleRef: "workspace_manager.py · commands/workspace.py",
    commandSnippet: "ctf add forensics/paper-map --points 150",
    docSlug: "workspaces",
  },
  {
    id: "offline-cache-search",
    tag: { en: "OFFLINE SQLITE", tr: "ÇEVRİMDIŞI SQLITE" },
    title: {
      en: "Offline Cache & Literal Search",
      tr: "Çevrimdışı Önbellek ve Birebir Arama",
    },
    summary: {
      en: "ctf sync --offline contacts CTFd and populates ctf_cache.db (SQLite WAL). Filter locally with ctf list --offline using literal case-insensitive --search/-s (256 B cap, zero regex), --category, mutually exclusive --solved/--unsolved, and --profile.",
      tr: "ctf sync --offline, CTFd’ye bağlanıp ctf_cache.db (SQLite WAL) önbelleğini doldurur. Birebir büyük/küçük harf duyarsız --search/-s (256 B sınırı, regex yok), --category, --solved/--unsolved ve --profile ile yerel filtreleme yapın.",
    },
    moduleRef: "offline_cache.py · services/challenges.py",
    commandSnippet: "ctf list --offline --search map --unsolved --json",
    docSlug: "offline",
  },
  {
    id: "multi-profile",
    tag: { en: "PROFILES", tr: "PROFİLLER" },
    title: {
      en: "XDG Multi-Profile Registry",
      tr: "XDG Çoklu Profil Kayıt Defteri",
    },
    summary: {
      en: "Organize multiple local CTF workspaces via ctf profile {list, show, add, use, remove} stored in $XDG_CONFIG_HOME/ctfshitcli/profiles.json (0o700 dir, 0o600 atomic JSON) without copying credentials or deleting workspace files on remove.",
      tr: "Birden çok yerel CTF çalışma alanını $XDG_CONFIG_HOME/ctfshitcli/profiles.json (0o700 dizin, 0o600 atomik JSON) içinde ctf profile {list, show, add, use, remove} ile kimlik bilgisi kopyalamadan yönetin.",
    },
    moduleRef: "services/profiles.py · commands/profile.py",
    commandSnippet: "ctf profile add example-2026 --workspace /srv/ctf/example --use",
    docSlug: "profiles",
  },
  {
    id: "diagnostics-status",
    tag: { en: "DIAGNOSTICS", tr: "TANILAMA" },
    title: {
      en: "Read-Only Doctor & Workspace Status",
      tr: "Salt Okunur Doctor ve Durum Özeti",
    },
    summary: {
      en: "ctf doctor [--json] runs 10 read-only checks with zero network calls and zero ctf_client.log writes. ctf status [--json] inspects .challenge.json and mode=ro SQLite counts without disclosing flags or tokens.",
      tr: "ctf doctor [--json] sıfır ağ çağrısı ve sıfır günlük yazımıyla 10 salt okunur kontrol çalıştırır. ctf status [--json] bayrak veya belirteç sızdırmadan .challenge.json ve mode=ro SQLite sayılarını özetler.",
    },
    moduleRef: "services/diagnostics.py · services/status.py",
    commandSnippet: "ctf doctor --json && ctf status --json",
    docSlug: "diagnostics",
  },
  {
    id: "trusted-origin-pull",
    tag: { en: "SECURITY BOUNDARY", tr: "GÜVENLİK SINIRI" },
    title: {
      en: "Trusted-Origin Pull & Safe Extraction",
      tr: "Güvenilir Kaynak İndirme ve Güvenli Çıkarma",
    },
    summary: {
      en: "ctf pull [--extract] isolates CTFd Authorization and cookies to the trusted origin, strips credentials on cross-origin redirects, streams .part files (0o600), and validates archives against traversal, symlinks, and ArchiveLimits (256 MiB / 1,000 members).",
      tr: "ctf pull [--extract] Authorization ve çerezleri güvenilir kaynağa yalıtır, kaynaklar arası yönlendirmede kimlik bilgilerini temizler, .part (0o600) akıtır ve arşivleri 256 MiB / 1.000 öğe ArchiveLimits ile doğrular.",
    },
    moduleRef: "file_downloader.py · archive_security.py",
    commandSnippet: "ctf pull --id 109 --extract",
    docSlug: "workspaces",
  },
  {
    id: "local-tui",
    tag: { en: "LOCAL INTERFACE", tr: "YEREL ARAYÜZ" },
    title: { en: "Browse without a connection", tr: "Bağlantı olmadan terminalde gezinin" },
    summary: {
      en: "Inspect cached challenges, profiles, diagnostics and statistics in a read-only Rich interface. Print a single frame with --snapshot.",
      tr: "Önbellekteki görevleri, profilleri, tanılamayı ve istatistikleri salt okunur Rich arayüzünde inceleyin. --snapshot ile tek kare çıktı alın.",
    },
    moduleRef: "local_tui.py · services/browser.py",
    commandSnippet: "python -m ctfshitcli.local_tui --snapshot",
    docSlug: "local-terminal",
  },
  {
    id: "workspace-portability",
    tag: { en: "PORTABILITY", tr: "TAŞINABİLİRLİK" },
    title: { en: "Move selected workspace files", tr: "Seçili çalışma alanı dosyalarını taşıyın" },
    summary: {
      en: "Preview, export and restore selected metadata and Markdown. Bundles exclude credentials, attempt history and caches. Review the included files before sharing.",
      tr: "Seçili üstveriyi ve Markdown dosyalarını önizleyin, dışa aktarın veya geri yükleyin. Kimlik bilgileri, deneme geçmişi ve önbellekler pakete girmez. Paylaşmadan önce dosyaları inceleyin.",
    },
    moduleRef: "services/portability.py",
    commandSnippet: "ctf export workspace --output example.tar.gz --dry-run",
    docSlug: "portability",
  },
  {
    id: "workspace-reporting",
    tag: { en: "REPORTING", tr: "RAPORLAMA" },
    title: { en: "Review and share progress", tr: "İlerlemeyi inceleyin ve paylaşın" },
    summary: {
      en: "Review local and saved team statistics, then generate Markdown, HTML, JSON or category CSV. Add a metadata summary from an existing DayiStegoSolver report to Markdown, HTML or JSON.",
      tr: "Yerel ve kayıtlı takım istatistiklerini inceleyin. Markdown, HTML, JSON veya kategori bazında CSV üretin. Mevcut bir DayiStegoSolver raporunun üstveri özetini Markdown, HTML veya JSON’a ekleyin.",
    },
    moduleRef: "services/stats.py · services/reporting.py · services/dayi_interop.py",
    commandSnippet: "ctf report --format markdown",
    docSlug: "reports",
  },
];

export interface ArchitectureInvariant {
  key: Record<Locale, string>;
  value: string;
  detail: Record<Locale, string>;
}

export const ARCHITECTURE_INVARIANTS: ArchitectureInvariant[] = [
  {
    key: { en: "Config file permissions", tr: "Yapılandırma dosyası izinleri" },
    value: "0o600 / 0o700",
    detail: {
      en: ".ctf_config.json, .part downloads, write-ups, and XDG profile registry enforce owner-only POSIX permissions.",
      tr: ".ctf_config.json, .part indirmeleri, çözümler ve XDG profil kaydı yalnızca sahip POSIX izinlerini uygular.",
    },
  },
  {
    key: { en: "Archive limits", tr: "Arşiv sınırları" },
    value: "256 MiB / 1,000",
    detail: {
      en: "Safe extraction rejects symlinks, path traversal, and archives exceeding 256 MiB or 1,000 member entries.",
      tr: "Güvenli çıkarma; sembolik bağlantıları, yol aşımını ve 256 MiB veya 1.000 öğeyi aşan arşivleri reddeder.",
    },
  },
  {
    key: { en: "Search query limit", tr: "Arama sorgusu sınırı" },
    value: "256 B",
    detail: {
      en: "ctf list --offline -s performs bounded literal case-insensitive matching with zero regex engine exposure.",
      tr: "ctf list --offline -s düzenli ifade motoru kullanmadan sınırlı birebir büyük/küçük harf duyarsız eşleştirme yapar.",
    },
  },
  {
    key: { en: "CLI JSON output limit", tr: "CLI JSON çıktı sınırı" },
    value: "10 MiB",
    detail: {
      en: "Allowlisted structured JSON payloads validate schema_version 1.0 within MAX_JSON_OUTPUT_BYTES.",
      tr: "İzin listeli yapılandırılmış JSON çıktıları MAX_JSON_OUTPUT_BYTES içinde schema_version 1.0 doğrular.",
    },
  },
];
