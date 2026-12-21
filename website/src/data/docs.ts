import { RELEASE_INSTALL, WINDOWS_INSTALL, type Locale } from "./i18n";

export interface DocSection {
  id: string;
  heading: Record<Locale, string>;
  body: Record<Locale, string[]>;
  code?: string;
  links?: { href: string; label: Record<Locale, string> }[];
}

export interface DocPageSpec {
  slug: string;
  title: Record<Locale, string>;
  summary: Record<Locale, string>;
  sections: DocSection[];
}

export const DOC_PAGES: DocPageSpec[] = [
  {
    slug: "getting-started",
    title: { en: "Getting Started", tr: "Hızlı Başlangıç" },
    summary: {
      en: "Initialize your first CTFd workspace, verify local health with ctf doctor, and sync challenges for offline work.",
      tr: "İlk CTFd çalışma alanınızı başlatın, ctf doctor ile yerel sağlığı doğrulayın ve çevrimdışı çalışma için görevleri eşitleyin.",
    },
    sections: [
      {
        id: "overview",
        heading: { en: "1. Verify CLI Entrypoint", tr: "1. CLI Giriş Noktasını Doğrulayın" },
        body: {
          en: [
            "After installing csl-ctfshitcli v3.0.0 into a Python >=3.9 virtual environment, verify the ctf entrypoint and inspect the public commands.",
          ],
          tr: [
            "csl-ctfshitcli v3.0.0 paketini Python >=3.9 sanal ortamına kurduktan sonra ctf giriş noktasını doğrulayın ve komut listesini inceleyin.",
          ],
        },
        code: "ctf --help\nctf doctor --json",
      },
      {
        id: "init-workspace",
        heading: { en: "2. Initialize Workspace & Sync", tr: "2. Çalışma Alanını Başlatın ve Eşitleyin" },
        body: {
          en: [
            "Replace the example URL with your event URL and enter the API token at the hidden prompt. Change into the new workspace. The sync command contacts CTFd and saves a snapshot for offline listing.",
          ],
          tr: [
            "Örnek adresi yarışma adresinizle değiştirin ve API token’ını gizli istemde girin. Yeni çalışma alanına geçin. Eşitleme komutu CTFd’ye bağlanır ve görevleri çevrimdışı listelemek için kaydeder.",
          ],
        },
        code: "ctf init https://ctf.example.invalid --name example-2026\ncd example-2026\nctf sync --offline\nctf list --offline",
      },
    ],
  },
  {
    slug: "installation",
    title: { en: "Installation", tr: "Kurulum" },
    summary: {
      en: "Install csl-ctfshitcli v3.0.0 from GitHub Releases using Python 3.9 or newer.",
      tr: "csl-ctfshitcli v3.0.0 paketini Python 3.9 veya daha yeni bir sürümle GitHub Releases üzerinden kurun.",
    },
    sections: [
      {
        id: "requirements",
        heading: { en: "1. Requirements & Dependencies", tr: "1. Gereksinimler ve Bağımlılıklar" },
        body: {
          en: [
            "Requires Python >=3.9. Core runtime dependencies declared in pyproject.toml: aiohttp, python-dotenv, rich, pydantic, click, watchdog, and yarl.",
            "This guide covers v3.0.0. Install the release wheel from GitHub in a Python virtual environment.",
          ],
          tr: [
            "Python >=3.9 gerektirir. pyproject.toml içinde tanımlanan temel çalışma zamanı bağımlılıkları: aiohttp, python-dotenv, rich, pydantic, click, watchdog ve yarl.",
            "Bu rehber v3.0.0 sürümünü kapsar. GitHub’daki wheel paketini bir Python sanal ortamına kurun.",
          ],
        },
        code: RELEASE_INSTALL.join("\n"),
      },
      {
        id: "windows",
        heading: { en: "Windows PowerShell", tr: "Windows PowerShell" },
        body: {
          en: ["Use the virtual environment’s Python and CLI directly. POSIX permissions and live workspace restore requirements differ by platform."],
          tr: ["Sanal ortamın Python ve CLI dosyalarını doğrudan çalıştırın. POSIX izinleri ve çalışma alanı geri yükleme gereksinimleri platforma göre değişir."],
        },
        code: WINDOWS_INSTALL.join("\n"),
      },
      {
        id: "completions",
        heading: { en: "2. Optional Shell Completions", tr: "2. İsteğe Bağlı Kabuk Tamamlamaları" },
        body: {
          en: [
            "Emit static autocompletion scripts for bash, zsh, or fish without modifying shell rc files automatically.",
          ],
          tr: [
            "Kabuk rc dosyalarını otomatik değiştirmeden bash, zsh veya fish için statik otomatik tamamlama betikleri üretin.",
          ],
        },
        code: "ctf completion bash\nctf completion zsh\nctf completion fish",
      },
    ],
  },
  {
    slug: "configuration",
    title: { en: "Configuration", tr: "Yapılandırma" },
    summary: {
      en: "Manage .ctf_config.json settings safely with ctf config and ctf set.",
      tr: ".ctf_config.json ayarlarını ctf config ve ctf set ile güvenle yönetin.",
    },
    sections: [
      {
        id: "config-file",
        heading: { en: "1. Workspace Configuration (.ctf_config.json)", tr: "1. Çalışma Alanı Yapılandırması (.ctf_config.json)" },
        body: {
          en: [
            "Workspace settings live in .ctf_config.json with owner-only 0o600 permissions on POSIX hosts. Use ctf config to inspect active settings with tokens redacted.",
          ],
          tr: [
            "Çalışma alanı ayarları POSIX sistemlerde yalnızca sahip 0o600 izinleriyle .ctf_config.json içinde saklanır. Belirteçler sansürlü olarak ayarları görmek için ctf config kullanın.",
          ],
        },
        code: "ctf config\nctf set default_flat true",
      },
      {
        id: "privacy",
        heading: { en: "Credentials and optional online features", tr: "Kimlik bilgileri ve isteğe bağlı ağ özellikleri" },
        body: {
          en: [
            "Keep event credentials in the workspace configuration or a selected local environment file. POSIX file permissions limit access. The file contents are stored in plaintext.",
            "Live listing, synchronization, downloads, scoreboard tracking, hints and flag submissions use your configured CTFd instance. Watch can submit from local flag.txt files when you run it. A configured Discord webhook can receive notifications for submissions. Set discord_include_flag to false to omit flag values.",
          ],
          tr: [
            "Yarışma kimlik bilgilerini çalışma alanı yapılandırmasında veya seçtiğiniz yerel ortam dosyasında tutun. POSIX dosya izinleri erişimi sınırlar. Dosya içeriği düz metin olarak saklanır.",
            "Canlı listeleme, eşitleme, indirme, puan takibi, ipuçları ve flag gönderimi yapılandırdığınız CTFd sunucusunu kullanır. Watch’u çalıştırırsanız yerel flag.txt dosyalarından gönderim yapabilir. Discord webhook’u yapılandırıldıysa gönderim bildirimi alabilir. Flag değerini bildirimden çıkarmak için discord_include_flag ayarını false yapın.",
          ],
        },
        code: "ctf set discord_include_flag false",
      },
      {
        id: "json-schema",
        heading: { en: "2. Structured JSON Output (Schema v1.0)", tr: "2. Yapılandırılmış JSON Çıktısı (Şema v1.0)" },
        body: {
          en: [
            "Automation commands (doctor --json, status --json, list --offline --json) emit UTF-8 JSON stamped with schema_version \"1.0\" within a 10 MiB output limit.",
          ],
          tr: [
            "Otomasyon komutları (doctor --json, status --json, list --offline --json) 10 MiB çıktı sınırı içinde schema_version \"1.0\" damgalı UTF-8 JSON üretir.",
          ],
        },
        code: "ctf status --json",
      },
    ],
  },
  {
    slug: "workspaces",
    title: { en: "Workspaces & Downloads", tr: "Çalışma Alanları ve İndirmeler" },
    summary: {
      en: "Deterministic challenge scaffolding, trusted-origin downloads, and ArchiveLimits extraction.",
      tr: "Deterministik görev iskeleleri, güvenilir kaynak indirmeleri ve ArchiveLimits çıkarımı.",
    },
    sections: [
      {
        id: "scaffolding",
        heading: { en: "1. Scaffolding Challenge Directories", tr: "1. Görev Dizinlerini Oluşturma" },
        body: {
          en: [
            "ctf add creates deterministic category/challenge folders containing challenge.txt and .challenge.json while blocking path traversal outside the workspace root.",
          ],
          tr: [
            "ctf add, çalışma alanı kökü dışına yol aşımını engelleyerek challenge.txt ve .challenge.json içeren deterministik görev klasörleri oluşturur.",
          ],
        },
        code: "ctf add forensics/paper-map --points 150",
      },
      {
        id: "pull-extract",
        heading: { en: "2. Safe Attachment Downloads (ctf pull)", tr: "2. Güvenli Ek İndirmeleri (ctf pull)" },
        body: {
          en: [
            "ctf pull --extract keeps CTFd Authorization headers and cookies scoped to the trusted origin, strips credentials on cross-origin redirects, streams .part files (0o600), and enforces 256 MiB / 1,000-member ArchiveLimits.",
          ],
          tr: [
            "ctf pull --extract, CTFd Authorization başlıklarını ve çerezleri güvenilir kaynağa sınırlar, kaynaklar arası yönlendirmede kimlik bilgilerini temizler ve 256 MiB / 1.000 öğe ArchiveLimits uygular.",
          ],
        },
        code: "ctf pull --id 109 --extract",
      },
    ],
  },
  {
    slug: "offline",
    title: { en: "Offline Cache & Search", tr: "Çevrimdışı Önbellek ve Arama" },
    summary: {
      en: "Query cached CTFd challenges locally with SQLite WAL storage and literal search.",
      tr: "SQLite WAL depolaması ve birebir arama ile önbelleğe alınmış CTFd görevlerini yerel sorgulayın.",
    },
    sections: [
      {
        id: "sync-cache",
        heading: { en: "1. Populating ctf_cache.db", tr: "1. ctf_cache.db Veritabanını Doldurma" },
        body: {
          en: [
            "Use ctf sync --offline with an authenticated CTFd connection to save challenge metadata in SQLite. ctf list --offline reads the last snapshot without a connection or API token. It needs writable temporary storage for the private read-only snapshot. If data is missing, stale or the WAL is locked, close any cache writer and resync when connected.",
          ],
          tr: [
            "ctf sync --offline için kimlik doğrulamalı CTFd bağlantısı gerekir. Komut görev üstverilerini SQLite’a yazar. ctf list --offline son eşitlemeyi bağlantı ve API token’ı olmadan okur. Salt okunur kopya için yazılabilir bir geçici dizin gerekir. Önbellek eksik, eski veya WAL kilitliyse yazan işlemi kapatıp bağlantı kurduğunuzda yeniden eşitleyin.",
          ],
        },
        code: "ctf sync --offline\nctf list --offline --search map",
      },
      {
        id: "literal-search",
        heading: { en: "2. Literal Filtering (--search / -s)", tr: "2. Birebir Filtreleme (--search / -s)" },
        body: {
          en: [
            "Search cached challenges with --search/-s (case-insensitive literal substring up to 256 bytes, zero regex engine) combined with --category, --solved, or --unsolved.",
          ],
          tr: [
            "Önbelleğe alınmış görevleri --category, --solved veya --unsolved ile birleştirerek --search/-s (256 bayta kadar büyük/küçük harf duyarsız birebir alt dize, regex yok) ile arayın.",
          ],
        },
        code: "ctf list --offline --search map --unsolved --json",
      },
    ],
  },
  {
    slug: "profiles",
    title: { en: "Multi-Profile Registry", tr: "Çoklu Profil Kayıt Defteri" },
    summary: {
      en: "Switch cleanly between multiple local CTF workspaces without copying credentials.",
      tr: "Kimlik bilgilerini kopyalamadan birden çok yerel CTF çalışma alanı arasında temiz geçiş yapın.",
    },
    sections: [
      {
        id: "registry",
        heading: { en: "1. XDG Profile Storage", tr: "1. XDG Profil Depolaması" },
        body: {
          en: [
            "Profiles are registered in $XDG_CONFIG_HOME/ctfshitcli/profiles.json inside a 0o700 directory with 0o600 atomic JSON writes.",
            "Removing a profile unregisters the reference only—it never deletes local workspace directories or challenge files.",
          ],
          tr: [
            "Profiller, 0o700 dizin içinde 0o600 atomik JSON yazımlarıyla $XDG_CONFIG_HOME/ctfshitcli/profiles.json dosyasına kaydedilir.",
            "Bir profili kaldırmak yalnızca kaydı siler—yerel çalışma alanı dizinlerini veya görev dosyalarını asla silmez.",
          ],
        },
        code: "ctf profile add example-2026 --workspace /srv/ctf/example-2026 --use\nctf profile list\nctf profile show",
      },
    ],
  },
  {
    slug: "diagnostics",
    title: { en: "Diagnostics & Status", tr: "Tanılama ve Durum" },
    summary: {
      en: "Inspect configuration, cached progress and runtime checks locally.",
      tr: "Yapılandırmayı, önbellekteki ilerlemeyi ve çalışma ortamını yerelde inceleyin.",
    },
    sections: [
      {
        id: "doctor",
        heading: { en: "1. Read-Only Health Checks (ctf doctor)", tr: "1. Salt Okunur Sağlık Kontrolleri (ctf doctor)" },
        body: {
          en: [
            "ctf doctor executes 10 read-only checks covering Python version, config permissions, SQLite integrity, and environment readiness without touching ctf_client.log or the network.",
          ],
          tr: [
            "ctf doctor, ctf_client.log dosyasına veya ağa dokunmadan Python sürümünü, yapılandırma izinlerini, SQLite bütünlüğünü ve ortam hazırlığını kapsayan 10 salt okunur kontrol çalıştırır.",
          ],
        },
        code: "ctf doctor\nctf doctor --json",
      },
      {
        id: "status",
        heading: { en: "2. Workspace Summary (ctf status)", tr: "2. Çalışma Alanı Özeti (ctf status)" },
        body: {
          en: [
            "ctf status reads local .challenge.json files and cached SQLite counts to summarize solved vs open challenges without exposing flags or API tokens.",
          ],
          tr: [
            "ctf status, bayrakları veya API belirteçlerini sızdırmadan çözülen ve açık görevleri özetlemek için yerel .challenge.json dosyalarını ve önbellekteki SQLite sayılarını okur.",
          ],
        },
        code: "ctf status --json --profile example-2026",
      },
    ],
  },
  {
    slug: "local-terminal",
    title: { en: "Local terminal interface", tr: "Yerel terminal arayüzü" },
    summary: {
      en: "Browse your workspace and cache in a read-only terminal interface or print a static snapshot.",
      tr: "Çalışma alanını ve önbelleği salt okunur terminal arayüzünde gezinerek inceleyin veya tek kare çıktı alın.",
    },
    sections: [
      {
        id: "open-tui",
        heading: { en: "Open the local interface", tr: "Yerel arayüzü açın" },
        body: {
          en: [
            "Run this module inside your workspace with an interactive terminal. Use --workspace PATH to point it elsewhere. It is a Rich prototype with overview, cached challenges, profiles, diagnostics, docs and a stats tab. It reads local data and makes no network calls or workspace changes.",
            "The Rich Ember theme respects NO_COLOR. Type a choice and press Enter. Use 1–6 to open tabs, l for language, r to refresh and q to quit. In Challenges, / searches, f filters by solve status, n and p change page, a numbered row opens details and b goes back.",
          ],
          tr: [
            "Modülü çalışma alanınızda etkileşimli bir terminalden açın. Başka bir dizin için --workspace PATH verin. Rich ile hazırlanan bu prototipte genel bakış, önbellekteki görevler, profiller, tanılama, belgeler ve istatistik sekmeleri bulunur. Yerel verileri okur, ağ isteği göndermez ve çalışma alanını değiştirmez.",
            "Rich Ember teması NO_COLOR ayarını destekler. Seçimi yazıp Enter’a basın. 1–6 ile sekmeleri açın, l ile dili değiştirin, r ile yenileyin, q ile çıkın. Görevler sekmesinde / ile arayın, f ile çözüm durumuna göre filtreleyin, n ve p ile sayfa değiştirin. Satır numarası ayrıntıyı açar, b geri döner.",
          ],
        },
        code: "python -m ctfshitcli.local_tui",
      },
      {
        id: "snapshot",
        heading: { en: "Print a snapshot", tr: "Tek kare çıktı alın" },
        body: {
          en: ["Use --snapshot for one frame without prompts. --lang en|tr selects the interface language. For the separate cached challenge picker use ctf list --offline --interactive in a TTY. That picker cannot emit JSON."],
          tr: ["Etkileşimsiz tek kare için --snapshot kullanın. Arayüz dilini --lang en|tr ile seçin. Önbellekteki görevler için ayrı bir seçim ekranı açmak isterseniz terminalde ctf list --offline --interactive çalıştırın. Bu ekran JSON çıktısı üretmez."],
        },
        code: "python -m ctfshitcli.local_tui --snapshot --tab overview --lang tr",
      },
    ],
  },
  {
    slug: "portability",
    title: { en: "Workspace transfer", tr: "Çalışma alanı aktarımı" },
    summary: {
      en: "Preview a portable bundle and restore selected files to a compatible destination.",
      tr: "Taşınabilir paketi önizleyin ve seçili dosyaları uygun bir hedefe geri yükleyin.",
    },
    sections: [
      {
        id: "preview-export",
        heading: { en: "Preview a bundle before sharing", tr: "Paylaşmadan önce paketi önizleyin" },
        body: {
          en: [
            "Bundles include validated workspace and challenge metadata plus allowlisted Markdown such as README.md and writeup.md. Environment files, credentials, caches, attempt history, binary attachments and nested workspaces stay outside the bundle. Known secrets are masked in retained content, which can still contain other private information.",
            "Inspect the preview and the archive before sharing. Run the export again with --dry-run removed when ready to write the archive.",
          ],
          tr: [
            "Pakete doğrulanan çalışma alanı ve görev üstverileriyle README.md ve writeup.md gibi belirli Markdown dosyaları girer. Ortam dosyaları, kimlik bilgileri, önbellekler, deneme geçmişi, ikili ekler ve iç içe çalışma alanları paket dışında kalır. Bilinen sırlar maskelense de pakete giren dosyalarda başka özel bilgiler bulunabilir.",
            "Paylaşmadan önce önizlemeyi ve arşivin içeriğini inceleyin. Arşivi yazmaya hazır olduğunuzda komutu --dry-run seçeneğini kaldırarak çalıştırın.",
          ],
        },
        code: "ctf export workspace --output example.tar.gz --dry-run",
      },
      {
        id: "restore",
        heading: { en: "Restore to a fresh destination", tr: "Yeni bir hedefe geri yükleyin" },
        body: {
          en: [
            "Import validates the bundle manifest, file paths and checksums, then checks for destination conflicts. Use a fresh location and preview the import first. Live restore requires hardlink support and descriptor-relative directory operations on the destination platform and filesystem.",
            "Matching verified event bindings can be retained. Unverified restored challenge IDs remain available for inspection and require an explicit ID with event-bound operations. Restored workspace configurations set discord_include_flag=false. Configure event credentials separately.",
          ],
          tr: [
            "İçe aktarma, paket manifestini, dosya yollarını ve sağlama toplamlarını doğrular. Ardından hedefte çakışma olup olmadığına bakar. Yeni bir hedef seçin ve önce önizleyin. Geri yükleme için hedef dosya sistemi sabit bağlantıları, işletim sistemi de dosya tanıtıcısına göre dizin işlemlerini desteklemelidir.",
            "Doğrulanmış ve eşleşen yarışma bağlantıları korunabilir. Doğrulanamayan görev kimliklerini yerelde inceleyebilirsiniz. Bu görevlerle yarışmaya bağlı işlemlerde kimliği açıkça verin. Geri yüklenen çalışma alanlarında discord_include_flag=false olur. Yarışma kimlik bilgilerini ayrıca yapılandırın.",
          ],
        },
        code: "ctf import workspace --input example.tar.gz --dest restored --dry-run",
      },
    ],
  },
  {
    slug: "reports",
    title: { en: "Statistics and reports", tr: "İstatistik ve raporlar" },
    summary: {
      en: "Review local and team progress, choose a report format and summarize existing report-v1 files.",
      tr: "Yerel ve takım ilerlemesini inceleyin, rapor biçimini seçin ve mevcut report-v1 dosyalarını özetleyin.",
    },
    sections: [
      {
        id: "team-progress",
        heading: { en: "Review available progress", tr: "Kayıtlı ilerlemeyi inceleyin" },
        body: {
          en: ["ctf stats uses records in the current workspace or a named --profile. It shows completion, points, category totals and available local activity. The cached team snapshot may be stale or missing, and team data does not identify individual solvers."],
          tr: ["ctf stats geçerli çalışma alanının veya --profile ile seçtiğiniz profilin kayıtlarını kullanır. Tamamlanma oranını, puanları, kategori toplamlarını ve mevcut yerel etkinliği gösterir. Takım önbelleği eksik veya eski olabilir. Takım verisi görevi kimin çözdüğünü göstermez."],
        },
        code: "ctf stats --json",
      },
      {
        id: "formats",
        heading: { en: "Choose a report format", tr: "Rapor biçimini seçin" },
        body: {
          en: [
            "Markdown and self-contained HTML support English and Turkish. JSON keeps stable keys across languages. CSV contains category totals with spreadsheet formula guards and omits file-level interoperability summaries.",
            "Without --output the report goes to standard output. Choose a dedicated path to save it. The CLI protects environment files and the selected report-v1 inputs, but a normal existing destination can be replaced. Review event names, paths and other metadata before sharing. Use ctf export writeups -o writeups.md for a separate solved-challenge write-up.",
          ],
          tr: [
            "Markdown ve kendi başına açılabilen HTML, İngilizce ve Türkçe çıktı verebilir. JSON anahtarları dile göre değişmez. CSV, formül olarak yorumlanabilecek hücreleri korumaya alır ve kategori toplamlarını içerir. Dosya bazlı uyumluluk özetleri CSV’ye girmez.",
            "--output verilmezse rapor standart çıktıya yazılır. Kaydetmek için ayrı bir dosya yolu seçin. CLI ortam dosyalarını ve seçili report-v1 girdilerini korur, ancak sıradan bir hedef dosyanın üzerine yazabilir. Paylaşmadan önce yarışma adlarını, yolları ve diğer üstverileri inceleyin. Ayrı bir çözüm yazısı için ctf export writeups -o writeups.md kullanın.",
          ],
        },
        code: "ctf report --format html --output recap.html",
      },
      {
        id: "dayi-report",
        heading: { en: "Summarize a DayiStegoSolver report", tr: "DayiStegoSolver raporunu özetleyin" },
        body: {
          en: ["Pass an existing local report-v1.json with schema_version 1. The integration reads metadata such as the target basename, scan status and artifact counts. It never launches DayiStegoSolver or executes embedded commands. Raw flags and tool output stay out of the summary."],
          tr: ["schema_version değeri 1 olan mevcut bir yerel report-v1.json dosyası verin. Hedefin dosya adı, tarama durumu ve bulgu sayıları gibi üstveriler özete eklenir. DayiStegoSolver başlatılmaz ve gömülü komutlar çalıştırılmaz. Ham flag değerleri ve araç çıktıları özete girmez."],
        },
        code: "ctf report --format json --dayi-report report-v1.json",
        links: [
          { href: "/examples/report-v1.json", label: { en: "Synthetic report-v1.json", tr: "Örnek report-v1.json" } },
          { href: "https://github.com/MacallanTheRoot/DayiStegoSolver", label: { en: "DayiStegoSolver on GitHub", tr: "GitHub’da DayiStegoSolver" } },
        ],
      },
    ],
  },
  {
    slug: "troubleshooting",
    title: { en: "Troubleshooting", tr: "Sorun Giderme" },
    summary: {
      en: "Resolve common environment, permission, offline cache, and archive extraction errors.",
      tr: "Yaygın ortam, izin, çevrimdışı önbellek ve arşiv çıkarma hatalarını çözün.",
    },
    sections: [
      {
        id: "doctor-first",
        heading: { en: "1. Start with ctf doctor --json", tr: "1. ctf doctor --json ile Başlayın" },
        body: {
          en: [
            "Run ctf doctor --json inside your workspace directory to identify missing .ctf_config.json, loose file permissions, or uninitialized SQLite caches.",
          ],
          tr: [
            "Eksik .ctf_config.json, gevşek dosya izinleri veya başlatılmamış SQLite önbelleklerini belirlemek için çalışma alanı dizininizde ctf doctor --json çalıştırın.",
          ],
        },
        code: "ctf doctor --json",
      },
      {
        id: "common-issues",
        heading: { en: "2. Common Boundary Rejections", tr: "2. Yaygın Sınır Reddetmeleri" },
        body: {
          en: [
            "Search queries longer than 256 bytes are rejected by design. Reduce --search/-s to a concise literal substring.",
            "Archives exceeding 256 MiB or 1,000 entries, or containing symlinks/traversal paths, are blocked by ArchiveLimits.",
          ],
          tr: [
            "256 bayttan uzun arama sorguları tasarım gereği reddedilir. --search/-s değerini kısa bir birebir alt dizeye indirin.",
            "256 MiB veya 1.000 öğeyi aşan ya da sembolik bağlantı/yol aşımı içeren arşivler ArchiveLimits tarafından engellenir.",
          ],
        },
        code: "ctf list --offline --search map",
      },
    ],
  },
];
