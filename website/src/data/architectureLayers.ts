import type { Locale } from "./i18n";

export interface ArchitectureLayerSpec {
  id: string;
  index: string;
  blenderNode: string;
  modulePaths: string[];
  title: Record<Locale, string>;
  summary: Record<Locale, string>;
  invariant: Record<Locale, string>;
}

export const ARCHITECTURE_LAYERS: ArchitectureLayerSpec[] = [
  {
    id: "command-interface",
    index: "L1",
    blenderNode: "Layer_01_Command_Interface",
    modulePaths: ["src/ctfshitcli/cli.py", "src/ctfshitcli/commands/__init__.py"],
    title: {
      en: "Command Interface",
      tr: "Komut Arayüzü",
    },
    summary: {
      en: "Click defines public commands, subcommands, options and help.",
      tr: "Click komutları, alt komutları, seçenekleri ve yardım metnini tanımlar.",
    },
    invariant: {
      en: "Zero duplicate command registration; shell completions emit static scripts only.",
      tr: "Yinelenen komut kaydı yok; kabuk tamamlamaları yalnızca statik betik üretir.",
    },
  },
  {
    id: "workspace-org",
    index: "L2",
    blenderNode: "Layer_02_Workspace_Org",
    modulePaths: [
      "src/ctfshitcli/workspace_manager.py",
      "src/ctfshitcli/services/profiles.py",
      "src/ctfshitcli/config_manager.py",
    ],
    title: {
      en: "Workspace Organization",
      tr: "Çalışma Alanı Düzeni",
    },
    summary: {
      en: "Deterministic category/challenge scaffolding (challenge.txt, .challenge.json) and XDG multi-profile registry.",
      tr: "Deterministik kategori/görev iskeleleri (challenge.txt, .challenge.json) ve XDG çoklu profil kayıt defteri.",
    },
    invariant: {
      en: "Path-traversal containment + 0o700 dir / 0o600 atomic JSON permissions.",
      tr: "Yol aşımı koruması + 0o700 dizin / 0o600 atomik JSON izinleri.",
    },
  },
  {
    id: "local-storage",
    index: "L3",
    blenderNode: "Layer_03_Local_Storage",
    modulePaths: [
      "src/ctfshitcli/offline_cache.py",
      "src/ctfshitcli/file_downloader.py",
      "src/ctfshitcli/archive_security.py",
    ],
    title: {
      en: "Local Storage & Boundaries",
      tr: "Yerel Depolama ve Sınırlar",
    },
    summary: {
      en: "Offline SQLite WAL cache (ctf_cache.db) paired with trusted-origin downloads and bounded archive extraction.",
      tr: "Güvenilir kaynak indirmeleri ve sınırlı arşiv çıkarımıyla eşleşen çevrimdışı SQLite WAL önbelleği (ctf_cache.db).",
    },
    invariant: {
      en: "256 B literal search cap, mode=ro reads, 256 MiB / 1,000-member ArchiveLimits.",
      tr: "256 B birebir arama sınırı, mode=ro okumalar, 256 MiB / 1.000 öğe ArchiveLimits.",
    },
  },
  {
    id: "output-docs",
    index: "L4",
    blenderNode: "Layer_04_Output_Docs",
    modulePaths: [
      "src/ctfshitcli/output_json.py",
      "src/ctfshitcli/writeup_exporter.py",
      "src/ctfshitcli/services/diagnostics.py",
    ],
    title: {
      en: "Output & Documentation",
      tr: "Çıktı ve Belgeleme",
    },
    summary: {
      en: "Local diagnostics and statistics feed structured output. Workspace reports can include selected DayiStegoSolver report metadata.",
      tr: "Yerel tanılama ve istatistikler yapılandırılmış çıktıya dönüşür. Rapora seçili DayiStegoSolver üstverileri eklenebilir.",
    },
    invariant: {
      en: "Status JSON uses selected fields and stable schema keys.",
      tr: "Durum komutunun JSON çıktısı belirli alanları ve sabit şema anahtarlarını kullanır.",
    },
  },
];
