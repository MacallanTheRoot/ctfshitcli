import type { Locale } from "./i18n";

export interface FaqItem {
  id: string;
  question: Record<Locale, string>;
  answer: Record<Locale, string>;
}

export const FAQ_ITEMS: FaqItem[] = [
  {
    id: "python-os",
    question: {
      en: "Which Python versions and operating systems are supported?",
      tr: "Hangi Python sürümleri ve işletim sistemleri destekleniyor?",
    },
    answer: {
      en: "CtfShitCli (csl-ctfshitcli v3.0.0) requires Python >=3.9. Use a maintained Python version. POSIX permissions differ from Windows ACLs. Live bundle import also requires filesystem and platform support.",
      tr: "CtfShitCli (csl-ctfshitcli v3.0.0) Python >=3.9 gerektirir. Bakımı süren bir Python sürümü kullanın. POSIX izinleri Windows ACL’lerinden farklıdır. Paket geri yüklemek için dosya sistemi ve işletim sistemi desteği de gerekir.",
    },
  },
  {
    id: "pypi-install",
    question: {
      en: "Where can I download CtfShitCli?",
      tr: "CtfShitCli’yi nereden indirebilirim?",
    },
    answer: {
      en: "Download the release wheel from GitHub Releases and install it in a Python virtual environment. The installation guide has commands for Linux, macOS, and Windows.",
      tr: "Wheel paketini GitHub Releases üzerinden indirip bir Python sanal ortamına kurun. Kurulum rehberinde Linux, macOS ve Windows komutları bulunur.",
    },
  },
  {
    id: "offline-mode",
    question: {
      en: "How does offline mode work without an active CTFd connection?",
      tr: "Etkin bir CTFd bağlantısı olmadan çevrimdışı mod nasıl çalışır?",
    },
    answer: {
      en: "Run ctf sync --offline while connected to populate ctf_cache.db (SQLite WAL). Afterwards, ctf list --offline, ctf status and ctf doctor read local data. The cache reflects your last successful sync. ctf categories and live scoreboard tracking still need CTFd.",
      tr: "Bağlıyken ctf_cache.db (SQLite WAL) veritabanını doldurmak için ctf sync --offline çalıştırın. Ardından ctf list --offline, ctf status ve ctf doctor yerel verileri okur. Önbellek son başarılı eşitlemeyi yansıtır. ctf categories ve canlı puan takibi için CTFd bağlantısı gerekir.",
    },
  },
  {
    id: "credentials-redaction",
    question: {
      en: "Do ctf status, ctf doctor, or ctf config expose API tokens or flags?",
      tr: "ctf status, ctf doctor veya ctf config API belirteçlerini veya bayrakları sızdırır mı?",
    },
    answer: {
      en: "Diagnostics and status use selected fields, and ctf config masks credentials it displays. These outputs can include workspace paths and event details. A configured Discord notification can include flags. Set discord_include_flag=false to omit the flag value.",
      tr: "Tanılama ve durum komutları belirli alanları gösterir. ctf config görüntülenen kimlik bilgilerini maskeler. Bu çıktılarda çalışma alanı yolları ve yarışma bilgileri bulunabilir. Discord bildirimi flag değerini içerebilir. Bunu kaldırmak için discord_include_flag=false ayarını kullanın.",
    },
  },
  {
    id: "multi-profile",
    question: {
      en: "How do named profiles avoid mixing competition workspaces?",
      tr: "Adlandırılmış profiller yarışma çalışma alanlarının karışmasını nasıl önler?",
    },
    answer: {
      en: "ctf profile stores workspace path references in $XDG_CONFIG_HOME/ctfshitcli/profiles.json (0o700 dir, 0o600 atomic JSON). Each workspace retains its own .ctf_config.json and ctf_cache.db, and ctf profile remove never deletes your local challenge files.",
      tr: "ctf profile, çalışma alanı yol referanslarını $XDG_CONFIG_HOME/ctfshitcli/profiles.json (0o700 dizin, 0o600 atomik JSON) içinde saklar. Her çalışma alanı kendi .ctf_config.json ve ctf_cache.db dosyalarını korur; ctf profile remove yerel görev dosyalarınızı asla silmez.",
    },
  },
  {
    id: "website-vs-cli-tr",
    question: {
      en: "This website is available in Turkish—does the CLI itself output Turkish?",
      tr: "Bu web sitesi Türkçe sunuluyor—CLI uygulamasının kendisi de Türkçe çıktı veriyor mu?",
    },
    answer: {
      en: "Use ctf --lang tr before the subcommand, or set CTF_LANG=tr. Local commands, the TUI and human-readable reports have Turkish and English coverage. JSON keys and option names stay the same. Some legacy commands and Click help remain English.",
      tr: "Alt komuttan önce ctf --lang tr kullanın veya CTF_LANG=tr ayarlayın. Yerel komutların, terminal arayüzünün ve okuma amaçlı raporların İngilizce ve Türkçe desteği vardır. JSON anahtarları ve seçenek adları değişmez. Bazı eski komutların çıktıları ve Click yardım metni İngilizce kalır.",
    },
  },
  {
    id: "archive-limits",
    question: {
      en: "Why did ctf pull --extract reject an archive attachment?",
      tr: "ctf pull --extract neden bir arşiv ekini reddetti?",
    },
    answer: {
      en: "Safe archive extraction enforces ArchiveLimits (256 MiB maximum size, 1,000 maximum members) and rejects path traversal entries (../) or symlinks inside .zip, .tar.gz, .tgz, .tar.bz2, and .tar.xz files.",
      tr: "Güvenli arşiv çıkarma, ArchiveLimits (en fazla 256 MiB boyut, en fazla 1.000 öğe) uygular ve .zip, .tar.gz, .tgz, .tar.bz2 ve .tar.xz dosyaları içindeki yol aşımı girdilerini (../) veya sembolik bağlantıları reddeder.",
    },
  },
];
