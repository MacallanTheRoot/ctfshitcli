export type Locale = "en" | "tr";

export interface SiteCopy {
  langLabel: string;
  skipToContent: string;
  nav: {
    features: string;
    architecture: string;
    commands: string;
    docs: string;
    faq: string;
    install: string;
    github: string;
    menuOpen: string;
    menuClose: string;
    ariaPrimary: string;
    ariaFooter: string;
    ariaBreadcrumb: string;
    ariaHero: string;
    ariaSwitchLang: string;
  };
  hero: {
    eyebrow: string;
    headline: string;
    subhead: string;
    primaryCta: string;
    secondaryCta: string;
    installHint: string;
    copyCmd: string;
    copied: string;
    copiedStatus: string;
    scrollCue: string;
    altHeroImage: string;
  };
  reveal: {
    eyebrow: string;
    headline: string;
    body: string;
    metrics: { label: string; value: string }[];
  };
  inside: {
    eyebrow: string;
    headline: string;
    body: string;
    badge: string;
    items: { cmd: string; note: string }[];
  };
  architecture: {
    eyebrow: string;
    headline: string;
    body: string;
    toggleExploded: string;
    toggleAssembled: string;
    inspectHint: string;
    altAssembled: string;
    altExploded: string;
  };
  reassembly: {
    eyebrow: string;
    headline: string;
    body: string;
  };
  workbench: {
    eyebrow: string;
    headline: string;
    body: string;
    badge: string;
    play: string;
    pause: string;
    resume: string;
    replay: string;
    reset: string;
    copy: string;
    copied: string;
    expand: string;
    collapse: string;
    exitCodeLabel: string;
    linesLabel: string;
    readyHint: string;
    excerpt: string;
    copyFailed: string;
    openTerminal: string;
    statusIdle: string;
    statusTyping: string;
    statusOutput: string;
    statusPaused: string;
    statusCompleted: string;
    statusOff: string;
    btnPowerOff: string;
    btnPowerOn: string;
    btnPrev: string;
    btnNext: string;
    btnPlayPause: string;
    soundOn: string;
    soundOff: string;
    standbyTitle: string;
    standbyHint: string;
    powerOnCta: string;
    liveStarted: string;
    livePaused: string;
    liveResumed: string;
    liveCompleted: string;
    liveReset: string;
    liveCopied: string;
    livePowerOff: string;
    livePowerOn: string;
    liveSoundOn: string;
    liveSoundOff: string;
    dialogLabel: string;
  };
  capabilities: {
    eyebrow: string;
    headline: string;
    cards: {
      tag: string;
      title: string;
      body: string;
      code: string;
    }[];
  };
  nextAction: {
    eyebrow: string;
    headline: string;
    body: string;
    installTitle: string;
    installSteps: string[];
    copyAll: string;
    copied: string;
    links: {
      install: string;
      docs: string;
      commands: string;
      github: string;
    };
  };
  footer: {
    tagline: string;
    license: string;
    sourceNote: string;
    features: string;
    architecture: string;
    faq: string;
  };
  subpages: {
    backHome: string;
    featuresTitle: string;
    featuresLead: string;
    architectureTitle: string;
    architectureLead: string;
    invariantsTitle: string;
    docsTitle: string;
    docsLead: string;
    docsSidebarTitle: string;
    docsTocTitle: string;
    docsPrev: string;
    docsNext: string;
    docsSearchPlaceholder: string;
    docsSearchEmpty: string;
    docsResultsStatus: string;
    commandsTitle: string;
    commandsLead: string;
    commandsSearchPlaceholder: string;
    commandsAllCategories: string;
    commandsEmpty: string;
    commandsResultsStatus: string;
    colCommand: string;
    colCategory: string;
    colSummary: string;
    colFlags: string;
    installTitle: string;
    installLead: string;
    faqTitle: string;
    faqLead: string;
    notFoundTitle: string;
    notFoundBody: string;
    notFoundCta: string;
  };
}

const RELEASE_WHEEL = "https://github.com/MacallanTheRoot/ctfshitcli/releases/download/v3.0.0/csl_ctfshitcli-3.0.0-py3-none-any.whl";
export const RELEASE_URL = "https://github.com/MacallanTheRoot/ctfshitcli/releases/tag/v3.0.0";

export const RELEASE_INSTALL = [
  "python3 -m venv .venv",
  `.venv/bin/python -m pip install ${RELEASE_WHEEL}`,
  ".venv/bin/ctf --help",
];

export const WINDOWS_INSTALL = [
  "py -3 -m venv .venv",
  `.\\.venv\\Scripts\\python.exe -m pip install ${RELEASE_WHEEL}`,
  ".\\.venv\\Scripts\\ctf.exe --help",
];

export const COPY: Record<Locale, SiteCopy> = {
  en: {
    langLabel: "TR",
    skipToContent: "Skip to main content",
    nav: {
      features: "Features",
      architecture: "Architecture",
      commands: "Commands",
      docs: "Docs",
      faq: "FAQ",
      install: "Install",
      github: "GitHub",
      menuOpen: "Open navigation menu",
      menuClose: "Close navigation menu",
      ariaPrimary: "Primary navigation",
      ariaFooter: "Footer navigation",
      ariaBreadcrumb: "Breadcrumb",
      ariaHero: "Hero",
      ariaSwitchLang: "TR · Switch to Turkish",
    },
    hero: {
      eyebrow: "CtfShitCli · CTFd CLI",
      headline: "Your CTF workspace, in the terminal.",
      subhead: "Sync CTFd challenges, organize your competition files, and keep working offline. Review team progress and export a report when the event ends.",
      primaryCta: "Install v3.0.0",
      secondaryCta: "Try the terminal",
      installHint: "python3 -m venv .venv",
      copyCmd: "Copy",
      copied: "Copied",
      copiedStatus: "Setup command copied to clipboard.",
      scrollCue: "Scroll to see the monitor in action",
      altHeroImage: "Obsidian terminal monitor with copper rails",
    },
    reveal: {
      eyebrow: "01 // Prepare",
      headline: "One workspace per competition.",
      body: "Create a workspace for an event, add challenge folders and use named profiles to return to the right files and cache.",
      metrics: [
        { label: "Workspace", value: "Profiles" },
        { label: "Offline cache", value: "SQLite" },
        { label: "Local interface", value: "Rich" },
        { label: "Report formats", value: "4" },
      ],
    },
    inside: {
      eyebrow: "02 // Work offline",
      headline: "Find challenges you already synced.",
      body: "Sync over a CTFd connection before going offline. Then search your SQLite snapshot, inspect a challenge or open the read-only terminal interface.",
      badge: "LOCAL QUERIES",
      items: [
        { cmd: "ctf sync --offline", note: "Connect to CTFd to refresh the cache." },
        { cmd: "ctf list --offline --search map", note: "Find a challenge in your last snapshot." },
        { cmd: "ctf list --offline --interactive", note: "Browse, filter and open cached details in a terminal." },
        { cmd: "ctf doctor --json", note: "Check the workspace locally." },
      ],
    },
    architecture: {
      eyebrow: "03 // Architecture",
      headline: "See how the workspace fits together.",
      body: "Open the monitor to see where command handling, local storage, remote requests and terminal output fit.",
      toggleExploded: "Show layers",
      toggleAssembled: "Assemble monitor",
      inspectHint: "Select a layer to inspect its role.",
      altAssembled: "Assembled obsidian terminal architecture unit",
      altExploded: "Exploded four-layer internal architecture of CtfShitCli",
    },
    reassembly: {
      eyebrow: "04 // Review",
      headline: "See what your team has left to solve.",
      body: "Compare local workspace activity with the saved team snapshot. Export a report or preview the files that would travel in a workspace bundle.",
    },
    workbench: {
      eyebrow: "05 // Interactive terminal",
      headline: "Try it on the monitor.",
      body: "Choose a workflow and press Play. The demo shows sample results and runs entirely in your browser.",
      badge: "Interactive demo · Sample data",
      play: "Play",
      pause: "Pause",
      resume: "Resume",
      replay: "Replay",
      reset: "Reset",
      copy: "Copy command",
      copied: "Copied",
      expand: "Expand",
      collapse: "Close",
      exitCodeLabel: "EXIT",
      linesLabel: "lines",
      excerpt: "Output excerpt",
      copyFailed: "Could not copy. Select the command to copy it manually.",
      openTerminal: "Open terminal",
      readyHint: "Press Play to see sample output.",
      statusIdle: "READY",
      statusTyping: "TYPING",
      statusOutput: "STREAMING",
      statusPaused: "PAUSED",
      statusCompleted: "COMPLETE",
      statusOff: "STANDBY",
      btnPowerOff: "Power off monitor",
      btnPowerOn: "Power on monitor",
      btnPrev: "Previous category",
      btnNext: "Next category",
      btnPlayPause: "Play / Pause",
      soundOn: "Sound On",
      soundOff: "Sound Off",
      standbyTitle: "MONITOR IN STANDBY",
      standbyHint: "Turn the monitor on to return to the demo.",
      powerOnCta: "Power On",
      liveStarted: "Started demonstration: {command}",
      livePaused: "Demonstration paused.",
      liveResumed: "Demonstration resumed.",
      liveCompleted: "Demonstration completed with exit code {exitCode}.",
      liveReset: "Demo reset.",
      liveCopied: "Command copied to clipboard.",
      livePowerOff: "Monitor powered off into standby.",
      livePowerOn: "Monitor powered on.",
      liveSoundOn: "Monitor sound on.",
      liveSoundOff: "Monitor sound off.",
      dialogLabel: "Expanded interactive terminal demonstration",
    },
    capabilities: {
      eyebrow: "06 // Wrap up",
      headline: "Keep a record you can use.",
      cards: [
        {
          tag: "TEAM PROGRESS",
          title: "Review the saved team totals",
          body: "Compare completion and points by category. Team results reflect the saved CTFd snapshot and cannot establish who solved a challenge.",
          code: "ctf stats --json",
        },
        {
          tag: "PORTABILITY",
          title: "Preview a workspace bundle",
          body: "Move selected metadata and Markdown between machines. Preview what the bundle includes and review its contents before sharing.",
          code: "ctf export workspace --output example.tar.gz --dry-run",
        },
        {
          tag: "REPORTS",
          title: "Close the event with a report",
          body: "Export Markdown, HTML, JSON or category CSV. Use a dedicated output file when saving a report.",
          code: "ctf report --format html --output recap.html",
        },
        {
          tag: "INTEROPERABILITY",
          title: "Summarize an existing DayiStegoSolver report",
          body: "Read local report-v1 metadata and counts from a file you select. The integration summarizes the file without launching DayiStegoSolver or including raw flags and tool output.",
          code: "ctf report --format json --dayi-report report-v1.json",
        },
      ],
    },
    nextAction: {
      eyebrow: "07 // Install",
      headline: "Install CtfShitCli from GitHub.",
      body: "Install the GitHub release wheel in a Python virtual environment and check the command help.",
      installTitle: "Quick install · Linux / macOS",
      installSteps: RELEASE_INSTALL,
      copyAll: "Copy install steps",
      copied: "Copied",
      links: {
        install: "Installation Guide",
        docs: "Documentation",
        commands: "Command reference",
        github: "View on GitHub",
      },
    },
    footer: {
      tagline: "A terminal workspace for CTFd competitions.",
      license: "MIT License",
      sourceNote: "Documentation for v3.0.0.",
      features: "Features",
      architecture: "Architecture",
      faq: "FAQ",
    },
    subpages: {
      backHome: "Back to Overview",
      featuresTitle: "CTF workflows",
      featuresLead: "Prepare for a CTFd event, work offline and review what your team solved.",
      architectureTitle: "Architecture and data handling",
      architectureLead: "Follow the path from the CLI to local storage, optional network calls and structured output.",
      invariantsTitle: "Permissions and resource limits",
      docsTitle: "Documentation & Guides",
      docsLead: "Set up your workspace, browse the local cache, move selected files and generate reports.",
      docsSidebarTitle: "Documentation",
      docsTocTitle: "On this page",
      docsPrev: "Previous",
      docsNext: "Next",
      docsSearchPlaceholder: "Search docs and commands...",
      docsSearchEmpty: "No matching documentation sections or commands found.",
      docsResultsStatus: "{count} matching documentation items.",
      commandsTitle: "CLI Command Reference",
      commandsLead: "Search the public commands in the v3.0.0 release and see the options for each subcommand.",
      commandsSearchPlaceholder: "Search commands, options or descriptions…",
      commandsAllCategories: "All categories",
      commandsEmpty: "No commands match the current filter.",
      commandsResultsStatus: "Showing {count} matching commands.",
      colCommand: "Command",
      colCategory: "Subsystem",
      colSummary: "Behavior",
      colFlags: "Key Flags / Arguments",
      installTitle: "Install CtfShitCli",
      installLead: "Install the GitHub release wheel in a Python virtual environment.",
      faqTitle: "Frequently Asked Questions",
      faqLead: "Installation, offline work and how the CLI handles data.",
      notFoundTitle: "Page not found",
      notFoundBody:
        "The requested route does not exist under /ctfshitcli/. Use the navigation links below to return to verified documentation.",
      notFoundCta: "Return to CtfShitCli Home",
    },
  },
  tr: {
    langLabel: "EN",
    skipToContent: "Ana içeriğe atla",
    nav: {
      features: "Özellikler",
      architecture: "Mimari",
      commands: "Komutlar",
      docs: "Belgeler",
      faq: "SSS",
      install: "Kurulum",
      github: "GitHub",
      menuOpen: "Gezinme menüsünü aç",
      menuClose: "Gezinme menüsünü kapat",
      ariaPrimary: "Birincil gezinme",
      ariaFooter: "Altbilgi gezinmesi",
      ariaBreadcrumb: "İçerik haritası",
      ariaHero: "Giriş bölümü",
      ariaSwitchLang: "EN · İngilizceye geç",
    },
    hero: {
      eyebrow: "CtfShitCli · CTFd için CLI",
      headline: "CTF çalışma alanınız terminalde.",
      subhead: "CTFd görevlerini eşitleyin, yarışma dosyalarınızı düzenleyin ve çevrimdışı çalışmaya devam edin. Yarışma sonunda takımın ilerlemesini inceleyip rapor alın.",
      primaryCta: "v3.0.0 sürümünü kur",
      secondaryCta: "Terminali deneyin",
      installHint: "python3 -m venv .venv",
      copyCmd: "Kopyala",
      copied: "Kopyalandı",
      copiedStatus: "Kurulum komutu panoya kopyalandı.",
      scrollCue: "Monitörü çalışırken görmek için kaydırın",
      altHeroImage: "Bakır raylı obsidiyen terminal monitörü",
    },
    reveal: {
      eyebrow: "01 // Hazırlanın",
      headline: "Her yarışma için ayrı bir çalışma alanı.",
      body: "Yarışma için bir çalışma alanı açın ve görev klasörlerini oluşturun. Adlandırılmış profillerle ilgili dosyalara ve önbelleğe geri dönün.",
      metrics: [
        { label: "Çalışma alanı", value: "Profiller" },
        { label: "Çevrimdışı önbellek", value: "SQLite" },
        { label: "Yerel arayüz", value: "Rich" },
        { label: "Rapor biçimi", value: "4" },
      ],
    },
    inside: {
      eyebrow: "02 // Çevrimdışı çalışın",
      headline: "Daha önce eşitlediğiniz görevleri bulun.",
      body: "Çevrimdışı kalmadan önce CTFd’ye bağlanıp görevleri eşitleyin. Ardından SQLite önbelleğinde arayın, görev ayrıntılarına bakın veya salt okunur terminal arayüzünü açın.",
      badge: "YEREL SORGULAR",
      items: [
        { cmd: "ctf sync --offline", note: "Önbelleği yenilemek için CTFd’ye bağlanır." },
        { cmd: "ctf list --offline --search map", note: "Son eşitlemedeki görevleri arar." },
        { cmd: "ctf list --offline --interactive", note: "Terminalde önbelleği tarar, filtreler ve görev ayrıntılarını açar." },
        { cmd: "ctf doctor --json", note: "Çalışma alanını yerel olarak denetler." },
      ],
    },
    architecture: {
      eyebrow: "03 // Mimari",
      headline: "Çalışma alanının katmanlarını keşfedin.",
      body: "Monitörün katmanlarını açarak komutların, yerel verilerin, ağ isteklerinin ve terminal çıktısının yerini görün.",
      toggleExploded: "Katmanları göster",
      toggleAssembled: "Monitörü birleştir",
      inspectHint: "Görevini incelemek için bir katman seçin.",
      altAssembled: "Birleşik obsidiyen terminal mimari ünitesi",
      altExploded: "CtfShitCli dört katmanlı ayrıştırılmış iç mimarisi",
    },
    reassembly: {
      eyebrow: "04 // Gözden geçirin",
      headline: "Takımın çözmeyi bekleyen görevlerini görün.",
      body: "Yerel çalışma alanındaki kayıtları takımın son eşitlenen verileriyle karşılaştırın. Rapor alın veya bir çalışma alanı paketine hangi dosyaların gireceğini önizleyin.",
    },
    workbench: {
      eyebrow: "05 // Etkileşimli terminal",
      headline: "Terminali monitörde deneyin.",
      body: "Bir örnek seçin ve Oynat’a basın. Demo, örnek çıktıları tarayıcınızda gösterir.",
      badge: "Etkileşimli demo · Örnek veriler",
      play: "Oynat",
      pause: "Duraklat",
      resume: "Devam Et",
      replay: "Tekrar Oynat",
      reset: "Sıfırla",
      copy: "Komutu kopyala",
      copied: "Kopyalandı",
      expand: "Genişlet",
      collapse: "Kapat",
      exitCodeLabel: "ÇIKIŞ",
      linesLabel: "satır",
      excerpt: "Çıktıdan bir bölüm",
      copyFailed: "Kopyalanamadı. Komutu seçip elle kopyalayabilirsiniz.",
      openTerminal: "Terminali aç",
      readyHint: "Örnek çıktıyı görmek için Oynat’a basın.",
      statusIdle: "HAZIR",
      statusTyping: "YAZILIYOR",
      statusOutput: "AKIŞ",
      statusPaused: "DURAKLATILDI",
      statusCompleted: "TAMAMLANDI",
      statusOff: "BEKLEMEDE",
      btnPowerOff: "Monitörü kapat",
      btnPowerOn: "Monitörü aç",
      btnPrev: "Önceki kategori",
      btnNext: "Sonraki kategori",
      btnPlayPause: "Oynat / Duraklat",
      soundOn: "Ses Açık",
      soundOff: "Ses Kapalı",
      standbyTitle: "MONİTÖR BEKLEME MODUNDA",
      standbyHint: "Demoya dönmek için monitörü açın.",
      powerOnCta: "Monitörü Aç",
      liveStarted: "Demo başlatıldı: {command}",
      livePaused: "Demo duraklatıldı.",
      liveResumed: "Demo sürdürülüyor.",
      liveCompleted: "Demo {exitCode} çıkış koduyla tamamlandı.",
      liveReset: "Demo sıfırlandı.",
      liveCopied: "Komut panoya kopyalandı.",
      livePowerOff: "Monitör bekleme moduna alındı.",
      livePowerOn: "Monitör açıldı.",
      liveSoundOn: "Monitör sesi açıldı.",
      liveSoundOff: "Monitör sesi kapandı.",
      dialogLabel: "Genişletilmiş etkileşimli terminal demosu",
    },
    capabilities: {
      eyebrow: "06 // Yarışmayı kapatın",
      headline: "Yarışmadan geriye işe yarar kayıtlar kalsın.",
      cards: [
        {
          tag: "TAKIM İLERLEMESİ",
          title: "Takımın kayıtlı sonuçlarını inceleyin",
          body: "Kategoriye göre tamamlanma oranını ve puanları karşılaştırın. Takım sonuçları son CTFd eşitlemesini yansıtır. Görevi kimin çözdüğü bu veriden anlaşılamaz.",
          code: "ctf stats --json",
        },
        {
          tag: "TAŞINABİLİRLİK",
          title: "Çalışma alanı paketini önizleyin",
          body: "Seçili üstveriyi ve Markdown dosyalarını başka bir makineye taşıyın. Pakete girecek dosyaları önizleyin ve paylaşmadan önce içeriği inceleyin.",
          code: "ctf export workspace --output example.tar.gz --dry-run",
        },
        {
          tag: "RAPORLAR",
          title: "Yarışmayı bir raporla kapatın",
          body: "Markdown, HTML, JSON veya kategori bazında CSV oluşturun. Raporu kaydederken ayrı bir çıktı dosyası seçin.",
          code: "ctf report --format html --output recap.html",
        },
        {
          tag: "BİRLİKTE ÇALIŞMA",
          title: "Mevcut bir DayiStegoSolver raporunu özetleyin",
          body: "Seçtiğiniz yerel report-v1 dosyasından üstveri ve adetleri okuyun. DayiStegoSolver başlatılmaz. Ham flag değerleri ve araç çıktıları özete girmez.",
          code: "ctf report --format json --dayi-report report-v1.json",
        },
      ],
    },
    nextAction: {
      eyebrow: "07 // Kurulum",
      headline: "CtfShitCli’yi GitHub’dan kurun.",
      body: "GitHub’daki wheel paketini bir Python sanal ortamına kurun ve komut yardımını açın.",
      installTitle: "Hızlı kurulum · Linux / macOS",
      installSteps: RELEASE_INSTALL,
      copyAll: "Kurulum adımlarını kopyala",
      copied: "Kopyalandı",
      links: {
        install: "Kurulum Rehberi",
        docs: "Belgeler",
        commands: "Komut referansı",
        github: "GitHub'da Görüntüle",
      },
    },
    footer: {
      tagline: "CTFd yarışmaları için terminal çalışma alanı.",
      license: "MIT Lisansı",
      sourceNote: "v3.0.0 sürüm belgeleri.",
      features: "Özellikler",
      architecture: "Mimari",
      faq: "SSS",
    },
    subpages: {
      backHome: "Genel Bakışa Dön",
      featuresTitle: "CTF iş akışları",
      featuresLead: "CTFd yarışmasına hazırlanın, çevrimdışı çalışın ve takımın çözdüğü görevleri inceleyin.",
      architectureTitle: "Mimari ve veri işleme",
      architectureLead: "Komut satırından yerel depolamaya, isteğe bağlı ağ çağrılarına ve yapılandırılmış çıktıya uzanan yolu inceleyin.",
      invariantsTitle: "İzinler ve kaynak sınırları",
      docsTitle: "Belgeler ve Rehberler",
      docsLead: "Çalışma alanınızı kurun, yerel önbelleği inceleyin, seçili dosyaları taşıyın ve rapor alın.",
      docsSidebarTitle: "Belgeler",
      docsTocTitle: "Bu sayfada",
      docsPrev: "Önceki",
      docsNext: "Sonraki",
      docsSearchPlaceholder: "Belgelerde ve komutlarda ara...",
      docsSearchEmpty: "Eşleşen belge bölümü veya komut bulunamadı.",
      docsResultsStatus: "{count} eşleşen belge öğesi.",
      commandsTitle: "CLI Komut Referansı",
      commandsLead: "v3.0.0 sürümündeki herkese açık komutlarda arayın ve alt komutların seçeneklerine bakın.",
      commandsSearchPlaceholder: "Komut, seçenek veya açıklama ara…",
      commandsAllCategories: "Tüm kategoriler",
      commandsEmpty: "Geçerli filtreyle eşleşen komut yok.",
      commandsResultsStatus: "{count} eşleşen komut gösteriliyor.",
      colCommand: "Komut",
      colCategory: "Alt Sistem",
      colSummary: "Davranış",
      colFlags: "Temel Bayraklar / Argümanlar",
      installTitle: "CtfShitCli kurulumu",
      installLead: "GitHub’daki wheel paketini bir Python sanal ortamına kurun.",
      faqTitle: "Sıkça Sorulan Sorular",
      faqLead: "Kurulum, çevrimdışı çalışma ve CLI’nin verileri nasıl işlediği.",
      notFoundTitle: "Sayfa bulunamadı",
      notFoundBody:
        "İstenen yol /ctfshitcli/ altında mevcut değil. Doğrulanmış belgelere dönmek için aşağıdaki bağlantıları kullanın.",
      notFoundCta: "CtfShitCli Ana Sayfasına Dön",
    },
  },
};
