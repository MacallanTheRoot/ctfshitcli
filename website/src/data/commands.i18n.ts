import type { Locale } from "./i18n";
import generated from "./commands.generated.json";

export interface GeneratedParam {
  name: string;
  opts: string[];
  kind: "option" | "argument";
  required: boolean;
  value: string;
  choices: string[];
  multiple: boolean;
}

export interface GeneratedCommand {
  name: string;
  short_name: string;
  hidden: boolean;
  help: string;
  params: GeneratedParam[];
  subcommands: GeneratedCommand[];
}

export interface CommandLocalizedMeta {
  category: Record<Locale, string>;
  summary: Record<Locale, string>;
  example: string;
}

export const COMMAND_META: Record<string, CommandLocalizedMeta> = {
  init: {
    category: { en: "Workspace", tr: "Çalışma Alanı" },
    summary: {
      en: "Initialize .ctf_config.json (0o600) and offline SQLite cache in a workspace.",
      tr: "Çalışma alanında .ctf_config.json (0o600) ve çevrimdışı SQLite önbelleğini başlatır.",
    },
    example: "ctf init https://ctf.example.invalid --name example-2026",
  },
  add: {
    category: { en: "Workspace", tr: "Çalışma Alanı" },
    summary: {
      en: "Scaffold a category/challenge directory with challenge.txt and .challenge.json.",
      tr: "challenge.txt ve .challenge.json içeren görev dizini oluşturur.",
    },
    example: "ctf add forensics/paper-map --points 350",
  },
  list: {
    category: { en: "Challenges", tr: "Görevler" },
    summary: {
      en: "List challenges from CTFd or offline SQLite cache with literal --search/-s (256 B cap) and --json.",
      tr: "CTFd üzerinden veya 256 B birebir --search/-s ile çevrimdışı SQLite önbelleğinden görevleri listeler.",
    },
    example: "ctf list --offline --search map --unsolved --json",
  },
  pull: {
    category: { en: "Challenges", tr: "Görevler" },
    summary: {
      en: "Download challenge attachments with trusted-origin credential isolation and ArchiveLimits extraction.",
      tr: "Görev eklerini güvenilir kaynak kimlik yalıtımıyla indirir ve ArchiveLimits içinde çıkarır.",
    },
    example: "ctf pull --id 109 --extract",
  },
  submit: {
    category: { en: "Submissions", tr: "Gönderimler" },
    summary: {
      en: "Submit a flag to CTFd. Configured Discord notifications can include the flag depending on your settings.",
      tr: "CTFd’ye flag gönderir. Yapılandırılmış Discord bildirimleri, ayara bağlı olarak flag değerini içerebilir.",
    },
    example: "ctf submit --help",
  },
  bulk: {
    category: { en: "Submissions", tr: "Gönderimler" },
    summary: {
      en: "Submit multiple flags in batch from a local file with per-entry outcome reporting.",
      tr: "Yerel dosyadan toplu bayrak gönderimi ve giriş bazlı sonuç raporlaması yapar.",
    },
    example: "ctf bulk --help",
  },
  track: {
    category: { en: "Scoreboard", tr: "Puan Tablosu" },
    summary: {
      en: "Track CTFd scoreboard standings and rank progression from the terminal.",
      tr: "CTFd puan tablosu sıralamasını ve ilerlemesini terminalden takip eder.",
    },
    example: "ctf track --limit 10",
  },
  config: {
    category: { en: "Configuration", tr: "Yapılandırma" },
    summary: {
      en: "Display active workspace configuration with sensitive tokens redacted.",
      tr: "Etkin çalışma alanı yapılandırmasını hassas belirteçler sansürlü olarak gösterir.",
    },
    example: "ctf config",
  },
  set: {
    category: { en: "Configuration", tr: "Yapılandırma" },
    summary: {
      en: "Update validated configuration keys in .ctf_config.json while preserving 0o600 permissions.",
      tr: "0o600 izinlerini koruyarak .ctf_config.json içindeki doğrulanmış anahtarları günceller.",
    },
    example: "ctf set default_flat true",
  },
  categories: {
    category: { en: "Challenges", tr: "Görevler" },
    summary: {
      en: "Inspect challenge category breakdown and solve counts.",
      tr: "Görev kategorisi dağılımını ve çözüm sayılarını görüntüler.",
    },
    example: "ctf categories",
  },
  hint: {
    category: { en: "Challenges", tr: "Görevler" },
    summary: {
      en: "List or unlock challenge hints on the configured CTFd instance.",
      tr: "Yapılandırılmış CTFd örneğindeki görev ipuçlarını listeler veya açar.",
    },
    example: "ctf hint list --id 109",
  },
  submissions: {
    category: { en: "Submissions", tr: "Gönderimler" },
    summary: {
      en: "Inspect recorded local flag submission history.",
      tr: "Yerel olarak kaydedilmiş bayrak gönderim geçmişini görüntüler.",
    },
    example: "ctf submissions",
  },
  export: {
    category: { en: "Documentation", tr: "Belgeleme" },
    summary: {
      en: "Export solved challenge write-ups or package selected workspace files for transfer.",
      tr: "Çözülen görevlerin yazılarını dışa aktarır veya seçili çalışma alanı dosyalarını paketler.",
    },
    example: "ctf export writeups",
  },
  watch: {
    category: { en: "Automation", tr: "Otomasyon" },
    summary: {
      en: "Watch local flag.txt files for changes and auto-submit to CTFd.",
      tr: "Yerel flag.txt dosyalarındaki değişiklikleri izler ve CTFd'ye otomatik gönderir.",
    },
    example: "ctf watch --help",
  },
  sync: {
    category: { en: "Challenges", tr: "Görevler" },
    summary: {
      en: "Synchronize remote CTFd metadata into the local SQLite WAL cache (ctf_cache.db).",
      tr: "Uzak CTFd üstverilerini yerel SQLite WAL önbelleğine (ctf_cache.db) eşitler.",
    },
    example: "ctf sync --offline",
  },
  doctor: {
    category: { en: "Diagnostics", tr: "Tanılama" },
    summary: {
      en: "Run local checks for configuration, cache and runtime readiness without network access.",
      tr: "Yapılandırmayı, önbelleği ve çalışma ortamını ağ erişimi olmadan denetler.",
    },
    example: "ctf doctor --json",
  },
  status: {
    category: { en: "Diagnostics", tr: "Tanılama" },
    summary: {
      en: "Read event, challenge and cache summaries from the current workspace or a local profile.",
      tr: "Geçerli çalışma alanından veya bir yerel profilden etkinlik, görev ve önbellek özeti çıkarır.",
    },
    example: "ctf status --json",
  },
  profile: {
    category: { en: "Workspace", tr: "Çalışma Alanı" },
    summary: {
      en: "Manage named local workspace references in $XDG_CONFIG_HOME/ctfshitcli/profiles.json (0o600).",
      tr: "$XDG_CONFIG_HOME/ctfshitcli/profiles.json (0o600) içinde adlandırılmış çalışma alanı kayıtlarını yönetir.",
    },
    example: "ctf profile list",
  },
  import: {
    category: { en: "Workspace", tr: "Çalışma Alanı" },
    summary: {
      en: "Validate or restore a portable bundle into a compatible workspace.",
      tr: "Taşınabilir bir paketi doğrular veya uygun bir çalışma alanına geri yükler.",
    },
    example: "ctf import workspace --input example.tar.gz --dest restored --dry-run",
  },
  stats: {
    category: { en: "Reporting", tr: "Raporlama" },
    summary: {
      en: "Review completion, points and local activity from available workspace and team data.",
      tr: "Çalışma alanı ve takım verilerinden ilerlemeyi, puanları ve yerel kayıtları özetler.",
    },
    example: "ctf stats --json",
  },
  report: {
    category: { en: "Reporting", tr: "Raporlama" },
    summary: {
      en: "Generate Markdown, HTML, JSON or category CSV. Include selected local report-v1 summaries in Markdown, HTML or JSON.",
      tr: "Markdown, HTML, JSON veya kategori bazında CSV üretir. Markdown, HTML ve JSON çıktısına seçili yerel report-v1 özetleri eklenebilir.",
    },
    example: "ctf report --format csv",
  },
  completion: {
    category: { en: "Shell", tr: "Kabuk" },
    summary: {
      en: "Emit static shell autocompletion scripts for bash, zsh, or fish without modifying rc files.",
      tr: "Kabuk rc dosyalarını değiştirmeden bash, zsh veya fish için statik otomatik tamamlama üretir.",
    },
    example: "ctf completion bash",
  },
};

export const SUBCOMMAND_SUMMARIES: Record<string, Record<Locale, string>> = {
  "export workspace": { en: "Preview or bundle selected workspace metadata and Markdown.", tr: "Seçili üstveriyi ve Markdown dosyalarını önizler veya paketler." },
  "export writeups": { en: "Write solved challenge notes to a Markdown file.", tr: "Çözülen görevlerin notlarını bir Markdown dosyasına yazar." },
  "hint list": { en: "Fetch available hints.", tr: "Mevcut ipuçlarını getirir." },
  "hint unlock": { en: "Unlock a hint. The event can deduct points.", tr: "Bir ipucunu açar. Yarışma puan kesebilir." },
  "import workspace": { en: "Preview or restore a validated bundle.", tr: "Doğrulanmış paketi önizler veya geri yükler." },
  "profile add": { en: "Register a local workspace path.", tr: "Yerel çalışma alanının yolunu kaydeder." },
  "profile list": { en: "List registered workspaces.", tr: "Kayıtlı çalışma alanlarını listeler." },
  "profile remove": { en: "Remove a profile entry and keep workspace files.", tr: "Çalışma alanı dosyalarını koruyarak profil kaydını kaldırır." },
  "profile show": { en: "Inspect the active or named profile.", tr: "Etkin veya adı verilen profili gösterir." },
  "profile use": { en: "Choose the active local profile.", tr: "Etkin yerel profili seçer." },
};

export const COMMAND_BEHAVIOR: Record<string, Record<Locale, string>> = {
  list: { en: "CTFd or local with --offline. --interactive requires --offline and a terminal.", tr: "CTFd’ye bağlanır veya --offline ile yerel çalışır. --interactive için --offline ve bir terminal gerekir." },
  sync: { en: "Contacts CTFd. --offline writes the SQLite snapshot.", tr: "CTFd’ye bağlanır. --offline seçeneği SQLite önbelleğini yazar." },
  init: { en: "Prompts for an API token and writes workspace files. --force can overwrite the configuration.", tr: "API token’ını sorar ve çalışma alanı dosyalarını yazar. --force yapılandırmanın üzerine yazabilir." },
  pull: { en: "Downloads from the event. --overwrite replaces attachments and --delete-archive removes extracted archives.", tr: "Yarışmadan ek indirir. --overwrite eklerin üzerine yazar, --delete-archive çıkarılan arşivleri siler." },
  export: { en: "Writes local output. Use workspace --dry-run to preview a bundle.", tr: "Yerel çıktı yazar. Paketi önizlemek için workspace --dry-run kullanın." },
  import: { en: "Writes local workspace files. --dry-run previews the restore.", tr: "Yerel çalışma alanı dosyaları yazar. --dry-run geri yüklemeyi önizler." },
  report: { en: "Local. --output can replace an existing report file. Use a dedicated path.", tr: "Yerel çalışır. --output mevcut bir rapor dosyasının üzerine yazabilir. Ayrı bir yol seçin." },
  set: { en: "Updates workspace configuration on disk.", tr: "Diskteki çalışma alanı yapılandırmasını günceller." },
};

export const NETWORK_COMMANDS = new Set(["bulk", "categories", "hint", "submit", "track", "watch"]);

export interface MergedCommand extends GeneratedCommand {
  category: Record<Locale, string>;
  summary: Record<Locale, string>;
  example: string;
}

export const GENERATED_COMMANDS: MergedCommand[] = (
  generated.commands as GeneratedCommand[]
).map((cmd) => {
  const meta = COMMAND_META[cmd.name] ?? {
    category: { en: "CLI", tr: "CLI" },
    summary: { en: cmd.help, tr: cmd.help },
    example: `ctf ${cmd.name}`,
  };
  return {
    ...cmd,
    category: meta.category,
    summary: meta.summary,
    example: meta.example,
  };
});

export const PUBLIC_COMMAND_COUNT: number = generated.public_count;
export const ROOT_PARAMS: GeneratedParam[] = generated.root_params as GeneratedParam[];
