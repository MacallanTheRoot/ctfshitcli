<div align="center">
  <a href="#english">🇺🇸 English</a> | <a href="#turkce">🇹🇷 Türkçe</a>
</div>

<a id="english"></a>
# CSC - CtfShitCli v3.0

The ultimate CTFd Swiss Army Knife CLI designed for security researchers, CTF competitors, and team leads. Stop navigating clunky web interfaces during time-critical events—manage your entire CTF workflow directly from the terminal.

![Version](https://img.shields.io/badge/version-v3.0-blue?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)
![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=for-the-badge)
![Click](https://img.shields.io/badge/click-8.1%2B-orange?style=for-the-badge)

## 🚀 Core Modules & Features

### 🧠 Autonomous AI Analyzer (`ctf ai`)
When you are stuck on a challenge, run `ctf ai analyze` inside a single challenge directory. It validates the analysis root, collects only bounded eligible source/text files (`.c`, `.py`, `.php`, `.txt`, `.js`, `.go`, `.rs`, `.md`, `.json`), excludes protected workspace files, credential files, hidden directories, symlinks, hardlinks, and heuristic secret matches, displays an outbound-data preview, and requires explicit confirmation before sending context to Google Gemini (`x-goog-api-key` header). Use `--dry-run` for an offline preview or `--yes` for non-interactive authorization.

### 📜 Universal Script Generator (`ctf script`)
Stop rewriting the same boilerplate code for every competition! The Script Generator provides an arsenal of categorized, ready-to-use scripts:
- **Web:** Blind SQLi payloads, JWT Forgers, Padding Oracle scripts, SSTI Payload Generators.
- **Crypto:** RSA solvers, Z3 Theorem Provers, AES ECB Oracle Exploiters.
- **Pwn:** Standard `ret2libc` ROP skeletons using `pwntools`.
- **Forensics:** PCAP HTTP & DNS extractors using `scapy`.
- **OSINT:** Cross-platform username recon & enumeration scripts.
- **Stego:** LSB Extractors, Exif parsers.
Run `ctf script list` to see categories, and `ctf script generate <name>` to drop the solver into your current directory.

### 👁️ Watchdog & Auto Submitter (`ctf watch`)
Never worry about submitting flags manually again. The daemon runs in the background and watches your workspace for any `flag.txt` creation. It dynamically uses your custom `flag_format` (set via `ctf set flag_format CTF{}`) to parse the flag using regex, submits it to the CTFd API, logs the attempt locally, and can even trigger a **Discord Webhook** notification to alert your team!

### 📥 Smart Downloader & Safe Archive Extraction (`ctf pull`)
Downloading attachments is asynchronous, memory-efficient, and enforces trusted-origin authentication boundaries: CTFd `Authorization` headers and cookies are sent only to the configured CTFd origin and are stripped on external CDN URLs or cross-origin redirects (while preserving signed CDN query parameters). `ctf pull --extract` validates archive members and resource limits before committing files, supports `.zip`, `.tar.gz`, `.tgz`, `.tar.bz2`, and `.tar.xz`, and detects archive passwords in challenge descriptions without echoing raw passwords to the terminal.

### 🏗️ Deterministic Workspace Manager
- **`ctf init`:** Initializes a local SQLite cache and `.ctf_config.json`.
- **`ctf set`:** Dynamically update your configurations like `ctf set flag_format CTF{}` or `ctf set llm_api_key AIza...` without touching files.
- **`ctf add`:** Instantly scaffold a challenge directory (`web/easy-sqli`) with a clean `challenge.txt` setup, ready for action.

### 📊 Live Tracking, Local Statistics & Reporting
- **`ctf track`:** Launch a live scoreboard polling tracker in your terminal.
- **`ctf stats [--json] [--profile NAME]`:** Display read-only local workspace and team completion/point statistics without inventing missing data or inferring individual attribution from team-only records.
- **`ctf report --format markdown|json|csv|html [--output PATH] [--profile NAME] [--dayi-report PATH]`:** Generate structured local reports with language-invariant JSON, spreadsheet-safe CSV, localized Markdown, and self-contained static HTML (inline CSS, `@media print`, zero JavaScript or external requests). Report output protects `.env`, `.env.*`, `*.env`, and the current invocation’s explicit environment path. Use a dedicated output path.
- Each workspace has its own statistics and report totals. If a workspace declares an event, an explicit `--env` must select that event.
- **`ctf export writeups`:** Compile all your solved challenges and scripts into a single, beautifully formatted `writeups.md` file for your blog or GitHub.

### 🖥️ Local Rich TUI Prototype, Portability & Interoperability
- **Read-Only Rich TUI Prototype:** Inspect workspace overview, offline challenges, profiles, diagnostics, docs, and deferred statistics/report previews locally without Textual or network calls:
  ```bash
  python -m ctfshitcli.local_tui --workspace /path/to/workspace --snapshot --tab overview --lang en
  ```
- **Workspace Portability (`ctf export workspace` / `ctf import workspace`):** Export selected workspace metadata (`.ctf_config.json`, sanitized `.challenge.json`) and allowlisted UTF-8 docs (`README.md`, `notes.md`, `writeup.md`, `solution.md` with heuristic pattern redaction for known secret/flag formats) into a versioned `.tar.gz` bundle with SHA-256 manifest verification, `--dry-run` previews, conflict preservation (no automatic overwrites), and staged publication and rollback on error.
- **Read-Only DayiStegoSolver Interoperability:** `ctf report --dayi-report <path>` reads user-selected local DayiStegoSolver `report-v1.json` (`schema_version = 1`) metadata summaries only. CtfShitCli never launches DayiStegoSolver automatically, never executes embedded commands, and never exposes raw flags or tool output.
- **Localization (`--lang en|tr` / `CTF_LANG`):** Human-readable local CLI, TUI, Markdown, and HTML outputs support English (`en`) and Turkish (`tr`), while `--json` envelopes preserve stable field names across languages.

## 📦 Installation

```bash
git clone https://github.com/MacallanTheRoot/CSL-CtfShitCli.git
cd CSL-CtfShitCli

python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

pip install -e .
```

## 🎮 CLI Reference

| Command | Description |
|---|---|
| `ctf init <url>` | Initialize a new workspace directory for an event. |
| `ctf add <cat/name>` | Scaffold a challenge directory. |
| `ctf list [--offline]` | List challenges (grouped or flat), optionally from cache. |
| `ctf pull [--all] [--extract]` | Download and safely extract challenge file attachments within finite byte/file limits. |
| `ctf submit <flag>` | Submit a flag (auto-detects challenge ID). |
| `ctf bulk <csv>` | Bulk-submit flags from a CSV file. |
| `ctf hint list <id>` | List hints for a specific challenge. |
| `ctf hint unlock <id>` | Unlock a specific hint. |
| `ctf submissions <id>` | View your local flag submission history. |
| `ctf export writeups` | Export all solved challenges to a single Markdown file. |
| `ctf export workspace --output <path> [--dry-run] [--overwrite]` | Export selected workspace metadata and allowlisted docs to a versioned `.tar.gz` bundle. |
| `ctf import workspace --input <path> [--dest <dir>] [--dry-run]` | Validate manifest/SHA-256 checksums and import a workspace bundle without overwriting conflicts. |
| `ctf stats [--json] [--profile <name>]` | Display read-only local workspace and team statistics. |
| `ctf report [--format markdown\|json\|csv\|html] [--output <path>] [--dayi-report <path>]` | Generate a structured read-only local workspace report. |
| `ctf doctor [--json]` | Run read-only local environment, config, and cache diagnostics. |
| `ctf status [--json] [--profile <name>]` | Display a read-only summary of local scaffolds vs offline cache. |
| `ctf profile {list,show,add,use,remove}` | Manage named local CTF workspace references without moving files. |
| `ctf completion <bash\|zsh\|fish>` | Output a static shell autocompletion script. |
| `ctf script list` | List built-in CTF automation and solver scripts. |
| `ctf script generate <name>` | Generate an automation script in the cwd. |
| `ctf ai analyze [--dry-run] [--yes]` | Privacy-bounded local preview and explicit-consent AI analysis using Google Gemini. |
| `ctf watch [--all]` | Monitor `flag.txt` files and auto-submit upon changes. |
| `ctf sync --offline` | Sync the live workspace data to the offline SQLite cache. |
| `ctf track` | Launch the live scoreboard polling tracker. |
| `ctf categories` | Display category overview with solve statistics. |
| `ctf config` | Show and validate the active configuration. |
| `ctf set <key> <value>` | Update a config value in-place (prefer `--prompt` for secrets). |

## 🔒 Security & Workspace Safety

- **Credential Redaction:** Sensitive configuration values (`ctf_token`, `llm_api_key`, `discord_webhook_url`, and aliases `token`, `llm`, `discord`) and known token/webhook patterns are masked as `[REDACTED]` in `ctf_client.log`, `ctf set`, and `ctf config` output.
- **Configuration File Permissions:** On POSIX systems, `.ctf_config.json` is created and updated with `0600` (owner read/write only) permissions and refuses symlink or non-regular file targets. POSIX file permissions are access controls, not encryption at rest, and Windows ACLs behave differently.
- **Secure Credential Entry:** Prefer `ctf set <key> --prompt` (and `ctf init`'s hidden prompt) when entering API tokens, LLM keys, or Discord webhook URLs so secrets are not echoed or stored in shell history. Positional `ctf set <key> <value>` and `ctf init -t <token>` remain supported for backward compatibility, and arguments passed directly on the command line may be visible in shell history or process listings.
- **Historical Log Notice:** Existing `ctf_client.log` files created with earlier versions may contain previously logged plaintext credentials. If exposure is suspected, inspect or remove old log files and rotate affected tokens or webhook URLs.
- **Workspace Path Containment:** `ctf add` validates `<category>/<name>` paths against the trusted workspace root and rejects traversal segments (`..`, `.`), unintended absolute paths, backslashes, control characters, and unsafe symlinks.
- **Trusted-Origin Attachment Downloads:** `ctf pull` sends CTFd authentication headers only to the configured CTFd origin (`scheme`, canonical `host`, effective `port`), strips credentials and cookies on external URLs and cross-origin redirects (up to 5 hops, rejecting HTTPS-to-HTTP downgrades and restricted local/metadata targets), and preserves signed external CDN query parameters.
- **Attachment Integrity & Cleanup:** Attachment filenames and destinations are validated against traversal, protected workspace files, intra-batch duplicates, and symlinks/non-regular targets. Streams write to private `0600` temporary `.part` files, enforce finite download budgets (default `256 MiB`/file, `1 GiB` total, `200` files, `300s` per-request deadline; customizable via `--max-file-mb`, `--max-total-mb`), and atomically replace targets on completion, preserving existing file permissions on overwrite and cleaning up partial files on failure.
- **Safe Archive Extraction & Resource Limits:** `ctf pull --extract` supports `.zip`, `.tar.gz`, `.tgz`, `.tar.bz2`, and `.tar.xz`, rejecting traversal paths, symlinks, hardlinks, devices, FIFOs, sparse entries, duplicate paths, and collisions with existing or protected workspace files. Default extraction limits cap archives at `256 MiB` compressed input, `1,000` members, `100 MiB` per file, `256 MiB` total extracted (`--max-extract-mb`), path depth `32`, and `100x` compression ratio above `1 MiB`. TAR metadata is iterated incrementally up to the member cap, whereas Python's `zipfile` parses the ZIP central directory when opening (bounded by the compressed archive size cap). Failed or rejected extractions retain the archive and do not commit partial files; these protections do not constitute OS-level sandboxing of extracted file contents.
- **External AI Data Privacy & Resource Limits (`ctf ai analyze`):** AI analysis validates a challenge-level root (refusing `$HOME`, `/`, workspace roots, category containers, and unrelated git repos), excludes protected app files (`.ctf_config.json`, `.challenge.json`, `flags.csv`, `flag.txt`, `attempts.json`, `ctf_client.log`, `ctf_cache.db`), credential files/hidden directories (`.env*`, `.git/`, `.ssh/`, keys/certs), symlinks, hardlinks, and files matching heuristic secret patterns (heuristics cannot guarantee detection of every unknown secret). Reads are bounded (`64 KiB`/file, `256 KiB` context, `384 KiB` JSON payload, `50` files, `2,000` entries, depth `16`), and model discovery/generation is capped (`3` fallbacks, `512 KiB` discovery / `1 MiB` generation response, `90s` deadline). Selected data is previewed locally and transmitted to `https://generativelanguage.googleapis.com` (`x-goog-api-key` header, redirects rejected) only after explicit confirmation (default decline; non-interactive runs require `--yes`; `--dry-run` is 100% offline). Model output is untrusted text rendered with terminal control characters stripped and hyperlinks disabled.
- **Discord Webhook, API Retry & Script Safety:** `discord_webhook_url` requires an HTTPS Discord webhook endpoint (`discord.com` / `discordapp.com` / `canary.discord.com` / `ptb.discord.com`), disables redirects and `@everyone`/`@here` mentions (`allowed_mentions: {"parse": []}`), enforces a finite `10s` deadline, bounds outbound payloads (`8 KiB`) and error reads (`4 KiB`), redacts submitted flags and webhook URLs from logs, and supports `discord_include_flag` (via `ctf set discord_include_flag false`) to omit the flag spoiler from Discord embeds. CTFd API requests disable redirects, bound decoded JSON responses (`2 MiB` standard, `10 MiB` collections, `64 KiB` errors, JSON depth `64`), enforce monotonic operation deadlines, validate `Retry-After` headers safely, and run `1 + max_retries` attempts for idempotent `GET`/`HEAD`/`OPTIONS` requests while never automatically replaying non-idempotent `POST` requests (`ctf submit`, `ctf hint unlock`). `ctf script generate` returns a non-zero exit code on failure and refuses to overwrite existing files or symlinks unless `--force` is passed.
- **Submission Outcomes, History & Bulk CSV Bounds:** `ctf submit` and `ctf bulk` normalize remote responses (`correct`, `incorrect`, `already_solved`, `paused`, `ratelimited`, `error`, `unknown`), separate remote outcomes from local `.challenge.json`/`attempts.json` persistence, and avoid modifying a mismatched challenge directory when `--id` differs. Local `attempts.json` is bounded (`10 MiB`, `10,000` records, `16 KiB`/record, `200` rendered rows) and `ctf bulk` validates regular CSV files (`1 MiB`, `2,000` visited rows, `500` records, `4,096` field chars, `1,024` flag chars) before any submission. Exit codes distinguish accepted/already-solved (`0`), rejected/all-incorrect/invalid (`1`), paused/rate-limited (`3`), definite API error (`4`), and ambiguous outcome (`5`).
- **Configuration Consistency & Bounded Writeup Export (`ctf init`, `ctf set`, `ctf export writeups`):** Configuration resolution distinguishes missing files, missing keys, explicit blank values, and malformed/null `.ctf_config.json` files without silently switching events when an explicit `--env` file is missing or invalid; `ctf list --offline` resolves event identity without requiring API credentials and matches `ctf sync --offline`. `ctf set` validates URLs, numeric bounds (`poll_interval` `5–3600`, `api_timeout` `1–120`, `max_retries` `0–10`), `flag_format`, and `discord_webhook_url` before atomic publication. `ctf export writeups` uses bounded `os.scandir()` traversal, rejects symlinks/special files/hardlinks, enforces file/aggregate/output byte budgets, protects workspace files and input sources from overwrite, and publishes atomically (`0600`).
- **Watch Daemon & Offline Cache Reliability (`ctf watch`, `ctf sync --offline`, `ctf list --offline`):** `ctf watch` validates watch-root containment, rejects symlinks and special files (`O_NOFOLLOW | O_NONBLOCK`), enforces bounded `flag.txt` reads (`64 KiB`), match/queue/dedup caps (`16` matches/event, `1,024` flag chars, `64` pending events/submissions, `2,048` dedup entries), normalizes responses via shared Phase 3B outcomes without automatic `POST` replay, and shuts down tracked async tasks within finite timeouts. `ctf sync --offline` and `ctf list --offline` enforce explicit SQLite transactions/rollbacks, symlink/hardlink/special-file checks on `ctf_cache.db` and sidecars, non-secret event-origin matching, bounded row/byte limits (`5,000` sync / `10,000` stored / `5,000` query rows, `20 MiB` payload, `64 MiB` DB storage), read-only offline listing without network or credentials, and distinct personal vs team solved-state reporting. An active or uncheckpointed WAL is reported as locked until the writer closes or a writable cache command recovers it. Read-only access uses a bounded private SQLite snapshot and requires writable temporary storage even when the workspace is read-only.
- **Workspace Portability Privacy, Bounded Reads & DayiStegoSolver Interop (`ctf export workspace`, `ctf import workspace`, `ctf report --dayi-report`):** Bundle export uses a strict positive-inclusion model that strips secret/flag keys from `.challenge.json`, excludes `.env*`, tokens, passwords, SQLite caches, `attempts.json`, binary attachments, symlinks, and hardlinks, and redacts known workspace values and secret patterns in retained metadata and allowlisted Markdown docs (`README.md`, `notes.md`, `writeup.md`, `solution.md`). Nested workspaces stay outside the parent bundle. Metadata and Markdown can still contain arbitrary secrets. Use `--dry-run` to check the destination and list included paths without writing a bundle. Inspect the archived contents before sharing. Documentation reads are bounded incrementally (`PortabilityLimits`: `2 MiB`/file, `20 MiB` total, `25 MiB` archive, `500` files) before full allocation. Imports validate `manifest.json` (`format_version = "1.0"`), SHA-256 checksums, path containment, and destination conflicts, rolling back published files on failure and reporting any incomplete cleanup. DayiStegoSolver integration is strictly limited to read-only local `report-v1.json` metadata counts without raw flag exposure, auto-launch, or command execution. The summary displays basenames for target and report files, validates digest format, and removes known found flags and credential patterns from retained metadata.
- **Export destination protection.** Bundle export writes through a temporary file with `0600` permissions on POSIX and verifies the destination directory before publishing. On platforms with directory-descriptor support, it keeps staging, publication, and cleanup bound to the original directory. `--overwrite` requires a `.tar.gz` or `.tgz` destination. It protects the local profiles registry, environment files, workspace configuration, cached data, logs, and allowlisted documents.
- **Import requirements and interrupted transfers.** Live import requires a filesystem with hardlink support and a platform with descriptor-relative directory operations. The importer validates workspace settings, event URLs and challenge metadata against the portable format. Preview and live import both count planned files and new directories when checking the event configuration destination limit. It rejects paths that enter a nested destination workspace, preserves an explicit setting to omit flags from Discord notifications, and reserves directory handles before publication and reports when the process cannot open enough handles. It publishes individual files without overwriting and restores the workspace configuration last. An abrupt stop after publication starts can leave a staging directory with a `recovery.json` record of the planned paths, file identities, and checksums. Use the original bundle with a fresh destination to restore a complete copy. Import rejects event configurations or challenge metadata beneath an existing event, and rejects metadata-only challenges into an existing event. A local process can still change workspace markers after verification. Pause concurrent workspace changes during an import. A restored event configuration requires a destination without unverified challenge metadata or existing attempt history. Restored challenge IDs remain available for local inspection. An archive’s event address does not authenticate its challenge IDs. Use `--id` to select a restored challenge for submit, pull, or hint listing. Watch skips restored IDs. A manual submission through an explicit environment updates local challenge and attempt records only when the selected event matches the workspace event or, for a standalone challenge, its recorded restored origin. A legacy workspace without a declared event can establish that match from its default environment or an exported `CTF_URL`. An existing matching challenge binding can authorize local writeback for an explicit ID when the workspace has no event URL. For a standalone legacy challenge, selecting the same local `.env` that default discovery uses preserves local writeback. Bundle export can read a regular `.env` at the source workspace root within the configuration loader’s 1 MiB limit for redaction and legacy event discovery. Workspace export and import set `discord_include_flag=false` in portable workspace configurations. This preserves privacy when a preference lives in an excluded environment file. Environment files and credentials stay outside the bundle. If the source `.env` is excluded or unreadable, set `discord_include_flag=false` in the source workspace configuration to establish the preference before exporting. Cumulative expansion of dotenv values stops at 1,048,576 characters, and redaction has a separate work limit. Preview and live export stop when either limit is exceeded. A literal `DISCORD_INCLUDE_FLAG=off` avoids interpolation for that preference. Standalone export requires a source workspace config to carry an opt-out. If an existing legacy config omits the event URL, export can preserve the valid origin from its root `.env`. When that readable file omits `CTF_URL`, the exported process value can provide the origin. Import retains a challenge's existing event binding only when it matches the restored workspace event. An unverified challenge remains available for inspection without local submission updates. Watch honors the workspace's Discord flag opt-out even when credentials come from an explicitly selected environment. After restore, Watch can use default credentials from a same-event `.env` in the current directory. From a challenge directory, you can also select the file with `--env`. Watch applies the workspace opt-out with either selection.
- **Supported Python & Dependency Advisories:** Python `>=3.9` remains installable, while Python `>=3.10` is recommended so dependency resolution uses security-fixed `aiohttp`, `python-dotenv`, `pytest`, and `setuptools` releases without upstream Python 3.9 EOL advisories (Python 3.9 and 3.10 have both reached upstream EOL; `>=3.11` is recommended where available).

---

<a id="turkce"></a>
# CSC - CtfShitCli v3.0

Güvenlik araştırmacıları, CTF yarışmacıları ve takım kaptanları için tasarlanmış nihai CTFd İsviçre Çakısı CLI aracı. Zamanın kritik olduğu yarışmalarda hantal web arayüzleriyle uğraşmayı bırakın; tüm CTF iş akışınızı doğrudan terminalden yönetin.

![Sürüm](https://img.shields.io/badge/s%C3%BCr%C3%BCm-v3.0-blue?style=for-the-badge)
![Lisans](https://img.shields.io/badge/lisans-MIT-green?style=for-the-badge)
![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=for-the-badge)
![Click](https://img.shields.io/badge/click-8.1%2B-orange?style=for-the-badge)

## 🚀 Temel Modüller ve Özellikler

### 🧠 Otonom AI Analizörü (`ctf ai`)
Bir soruda tıkandığınızda tek bir challenge dizini içinde `ctf ai analyze` komutunu çalıştırın. Araç analiz kökünü doğrular, yalnızca sınırlı ve uygun kaynak/metin dosyalarını (`.c`, `.py`, `.php`, `.txt`, `.js`, `.go`, `.rs`, `.md`, `.json`) toplar; korunan çalışma alanı dosyalarını, kimlik bilgisi dosyalarını, gizli dizinleri, sembolik/sabit bağlantıları ve sezgisel (heuristic) gizli anahtar eşleşmelerini hariç tutar, yerel bir önizleme gösterir ve Google Gemini API'ye (`x-goog-api-key` başlığı ile) veri göndermeden önce açık onay ister. Çevrimdışı önizleme için `--dry-run`, etkileşimsiz onay için `--yes` kullanabilirsiniz.

### 📜 Evrensel Script Üretici (`ctf script`)
Her yarışmada aynı kodları baştan yazmaya son! Evrensel Script Üretici, size kategorize edilmiş bir cephanelik sunar:
- **Web:** Kör SQLi (Blind SQLi) payloadları, JWT Sahteciliği (Forge), SSTI Payload Jeneratörleri.
- **Crypto:** RSA çözücüler, Z3 Theorem Prover iskeletleri, AES ECB Oracle exploit taslakları.
- **Pwn:** `pwntools` tabanlı standart `ret2libc` ROP saldırı iskeletleri.
- **Forensics:** `scapy` ile otomatik PCAP HTTP ve DNS analizcileri.
- **OSINT:** Popüler platformlarda (GitHub, Twitter vb.) hızlı username recon betikleri.
- **Stego:** LSB Çıkarıcılar (Extractor), Exif analizcileri.
Kategorileri görmek için `ctf script list`, istediğiniz betiği dizine kopyalamak için `ctf script generate <isim>` komutunu kullanın.

### 👁️ Watchdog ve Otomatik Gönderici (`ctf watch`)
Flag bulduğunuzda submit etmekle uğraşmayın. Arka planda çalışan bu iblis (daemon), çalışma alanınızı izler. Bir yere `flag.txt` yazıldığı an milisaniyeler içinde Regex ile flag'i yakalar. Hatta `ctf set flag_format CTF{}` komutuyla tanımladığınız özel formatlara dinamik uyum sağlar. Başarılı gönderimleri lokal diske kaydeder ve dilerseniz takımınızın **Discord kanalına anında Webhook** atar!

### 📥 Akıllı İndirici ve Güvenli Arşiv Çıkarma (`ctf pull`)
Dosya ekleri `aiohttp` ile asenkron olarak indirilir ve güvenilen kaynak (trusted-origin) kimlik doğrulama sınırlarını uygular: CTFd `Authorization` başlıkları ve çerezleri yalnızca yapılandırılmış CTFd kaynağına gönderilir; harici CDN URL'lerinde ve kaynaklar arası yönlendirmelerde temizlenir (imzalı CDN sorgu parametreleri korunur). `ctf pull --extract`, `.zip`, `.tar.gz`, `.tgz`, `.tar.bz2` ve `.tar.xz` arşivlerini doğrulayıp kaynak sınırları içinde çıkarır ve soru açıklamasındaki arşiv parolasını terminale düz metin yazdırmadan kullanır.

### 🏗️ Deterministik Çalışma Alanı Yöneticisi
- **`ctf init`:** Lokal bir SQLite önbelleği ve `.ctf_config.json` başlatır.
- **`ctf set`:** Dosyalara dokunmadan `flag_format`, `llm_api_key`, `discord_webhook_url` gibi anahtarları canlı olarak günceller.
- **`ctf add`:** CTFd kategorisine göre temiz bir `challenge.txt` iskeleti oluşturarak ortamı analize hazır hale getirir.

### 📊 Canlı Takip, Yerel İstatistikler ve Raporlama
- **`ctf track`:** Rakiplerinizin ilerleyişini terminalinizden anlık scoreboard üzerinden izleyin.
- **`ctf stats [--json] [--profile AD]`:** Eksik veri uydurmadan ve takım-düzeyi kayıtlardan bireysel atıf çıkarmadan salt okunur yerel çalışma alanı ve takım istatistiklerini gösterir.
- **`ctf report --format markdown|json|csv|html [--output YOL] [--profile AD] [--dayi-report YOL]`:** Dil-bağımsız JSON, tablo-güvenli CSV, yerelleştirilmiş Markdown ve kendi kendine yeten statik HTML (satır içi CSS, `@media print`, sıfır JavaScript ve sıfır dış istek) biçimlerinde yapılandırılmış yerel raporlar üretir. Rapor çıktısı `.env`, `.env.*`, `*.env` ve komutta açıkça seçilen ortam dosyasını korur. Rapor için ayrı bir çıktı yolu kullanın.
- Her çalışma alanının istatistik ve rapor toplamları ayrıdır. Çalışma alanında etkinlik tanımlıysa açıkça seçilen `--env` bu etkinlikle eşleşmelidir.
- **`ctf export writeups`:** Çözdüğünüz tüm soruları, kodladığınız çözüm betiklerini ve açıklamaları tek bir harika `writeups.md` dosyasına dönüştürerek blogunuzda paylaşmaya hazır hale getirin.

### 🖥️ Yerel Rich TUI Prototipi, Taşınabilirlik ve Birlikte Çalışabilirlik
- **Salt Okunur Rich TUI Prototipi:** Textual bağımlılığı veya ağ isteği olmadan yerel çalışma alanı özeti, çevrimdışı sorular, profiller, tanılama, belgeler ve ertelenmiş istatistik/rapor önizlemelerini inceleyin:
  ```bash
  python -m ctfshitcli.local_tui --workspace /path/to/workspace --snapshot --tab overview --lang tr
  ```
- **Çalışma Alanı Taşınabilirliği (`ctf export workspace` / `ctf import workspace`):** Yalnızca temizlenmiş `.ctf_config.json`, sır/flag anahtarları ayıklanmış `.challenge.json` ve bilinen sır/flag kalıplarına karşı sezgisel olarak maskelenmiş izin verilen UTF-8 belgelerini (`README.md`, `notes.md`, `writeup.md`, `solution.md`) SHA-256 doğrulamalı sürümlü `.tar.gz` paketine aktarır; `--dry-run` önizleme, çakışma koruma, aşamalı yayınlama ve hata durumunda geri alma sağlar.
- **Salt Okunur DayiStegoSolver Uyumluluğu:** `ctf report --dayi-report <yol>` yalnızca kullanıcının seçtiği yerel `report-v1.json` (`schema_version = 1`) üstveri özetlerini okur; DayiStegoSolver'ı otomatik başlatmaz, gömülü komutları çalıştırmaz ve ham flag değerlerini sızdırmaz.
- **Yerelleştirme (`--lang en|tr` / `CTF_LANG`):** İnsan-okunur yerel CLI, TUI, Markdown ve HTML çıktıları İngilizce (`en`) ve Türkçe (`tr`) destekler; `--json` şemaları diller arasında kararlıdır. Python `>=3.9` desteklenir (`>=3.10`/`>=3.11` önerilir).

## 📦 Kurulum

```bash
git clone https://github.com/MacallanTheRoot/CSL-CtfShitCli.git
cd CSL-CtfShitCli

python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

pip install -e .
```

## 🎮 Komut Referansı

| Komut | Açıklama |
|---|---|
| `ctf init <url>` | Yeni bir etkinlik için çalışma alanı başlatır. |
| `ctf add <cat/name>` | Temiz bir challenge dizin iskeleti oluşturur. |
| `ctf list [--offline]` | Challenge'ları listeler (gerekirse çevrimdışı önbellekten). |
| `ctf pull [--all] [--extract]` | Dosya eklerini sonlu boyut/sayı sınırları içinde indirir ve güvenle klasöre çıkartır. |
| `ctf submit <flag>` | Flag gönderir (Challenge ID'sini otomatik algılar ve formatlar). |
| `ctf bulk <csv>` | CSV dosyasından toplu flag gönderimi yapar. |
| `ctf hint list <id>` | Belirli bir soruya ait ipuçlarını listeler. |
| `ctf hint unlock <id>` | Belirli bir ipucunun kilidini açar. |
| `ctf submissions <id>` | Lokal flag deneme geçmişinizi gösterir. |
| `ctf export writeups` | Çözülen tüm soruları tek bir Markdown dosyasına dönüştürür. |
| `ctf export workspace --output <yol> [--dry-run] [--overwrite]` | Seçili çalışma alanı üstverisini ve izinli belgeleri `.tar.gz` paketine aktarır. |
| `ctf import workspace --input <yol> [--dest <dizin>] [--dry-run]` | Manifest/SHA-256 doğrulaması yaparak çakışmaları ezmeden paketi içe aktarır. |
| `ctf stats [--json] [--profile <ad>]` | Salt okunur yerel çalışma alanı ve takım istatistiklerini gösterir. |
| `ctf report [--format markdown\|json\|csv\|html] [--output <yol>] [--dayi-report <yol>]` | Yapılandırılmış salt okunur yerel çalışma alanı raporu üretir. |
| `ctf doctor [--json]` | Salt okunur yerel ortam, yapılandırma ve önbellek tanılamasını çalıştırır. |
| `ctf status [--json] [--profile <ad>]` | Yerel dizinler ve çevrimdışı önbellek özetini gösterir. |
| `ctf profile {list,show,add,use,remove}` | Dosyaları taşımadan adlandırılmış yerel çalışma alanı profillerini yönetir. |
| `ctf completion <bash\|zsh\|fish>` | Statik kabuk otomatik tamamlama betiği üretir. |
| `ctf script list` | CTF'lerde zaman kazandıran hazır otomasyon betiklerini listeler. |
| `ctf script generate <name>` | Seçilen otomasyon scriptini bulunduğunuz dizine kaydeder. |
| `ctf ai analyze [--dry-run] [--yes]` | Gizlilik sınırlı yerel önizleme ve açık onaylı Google Gemini analizi yapar. |
| `ctf watch [--all]` | `flag.txt` dosyalarını izler ve değiştiğinde otomatik gönderir. |
| `ctf sync --offline` | Çalışma alanı verilerini çevrimdışı önbelleğe eşitler. |
| `ctf track` | Canlı skor tablosu takip aracını başlatır. |
| `ctf categories` | Çözüm istatistikleriyle kategori özetini gösterir. |
| `ctf config` | Aktif yapılandırmayı gösterir ve doğrular. |
| `ctf set <anahtar> <değer>` | Bir yapılandırma değerini anında günceller (gizli anahtarlar için `--prompt` önerilir). |

## 🔒 Güvenlik ve Çalışma Alanı Koruması

- **Kimlik Bilgisi Maskeleme:** Hassas yapılandırma alanları (`ctf_token`, `llm_api_key`, `discord_webhook_url` ve `token`, `llm`, `discord` takma adları) `ctf_client.log`, `ctf set` ve `ctf config` çıktılarında `[REDACTED]` olarak maskelenir.
- **Yapılandırma Dosyası İzinleri:** POSIX sistemlerde `.ctf_config.json` dosyası `0600` (yalnızca sahip okuma/yazma) izinleriyle oluşturulur/güncellenir ve sembolik bağlantıları (symlink) reddeder. POSIX izinleri erişim kontrolüdür; durağan şifreleme sağlamaz ve Windows ACL davranışı farklıdır.
- **Güvenli Gizli Anahtar Girişi:** Token, LLM anahtarı veya Discord webhook URL'si girerken kabuk geçmişinde ve işlem listelerinde görünmemesi için `ctf set <anahtar> --prompt` (ve `ctf init` gizli istemi) tercih edilmelidir. Geriye dönük uyumluluk için konumsal argümanlar desteklenmeye devam eder.
- **Eski Log Uyarısı:** Önceki sürümlerde oluşturulmuş `ctf_client.log` dosyaları düz metin kimlik bilgileri içerebilir; şüphe durumunda eski logları temizleyip ilgili anahtarları yenileyin.
- **Çalışma Alanı Yol Doğrulaması:** `ctf add`, yolları güvenilen çalışma alanı kökü içinde doğrular; üst dizin geçişlerini (`..`, `.`), mutlak yolları, ters eğik çizgileri ve güvenli olmayan sembolik bağlantıları reddeder.
- **Güvenilen Kaynaklı Ek İndirme:** `ctf pull`, CTFd kimlik doğrulama başlıklarını yalnızca yapılandırılmış CTFd kaynağına (`şema`, `sunucu`, `port`) gönderir; harici URL'lerde ve kaynaklar arası yönlendirmelerde (en fazla 5 yönlendirme, HTTPS→HTTP düşüşü ve kısıtlı yerel/metadata hedefleri reddedilir) kimlik bilgilerini ve çerezleri kaldırır, imzalı CDN sorgu parametrelerini korur.
- **Ek Bütünlüğü ve Temizleme:** Ek dosya adları ve hedefler yol geçişi, korunan çalışma alanı dosyaları, yinelenen adlar ve sembolik bağlantılara karşı doğrulanır. İndirmeler POSIX sistemlerde `0600` izinli geçici `.part` dosyalarına akıtılır, sonlu indirme bütçeleri uygular (varsayılan dosya başına `256 MiB`, toplam `1 GiB`, `200` dosya, istek başına `300s` süre sınırı; `--max-file-mb`, `--max-total-mb` ile özelleştirilebilir) ve tamamlandığında mevcut dosya izinlerini koruyarak atomik şekilde hedefe taşınır; hata durumunda yarım kalan dosyalar temizlenir.
- **Güvenli Arşiv Çıkarma ve Kaynak Sınırları:** `ctf pull --extract` `.zip`, `.tar.gz`, `.tgz`, `.tar.bz2` ve `.tar.xz` biçimlerini destekler; yol geçişlerini, sembolik/sabit bağlantıları, aygıt/FIFO/seyrek (sparse) girdileri, yinelenen yolları ve mevcut ya da korunan dosyalarla çakışmaları reddeder. Varsayılan sınırlar: en fazla `256 MiB` sıkıştırılmış arşiv, `1.000` öğe, dosya başına `100 MiB`, toplam `256 MiB` çıkarılan veri (`--max-extract-mb`), derinlik `32` ve `1 MiB` üzerinde `100x` sıkıştırma oranı. TAR üstverileri öğe sınırına kadar artımlı okunur; Python `zipfile` ise açılışta merkezi dizini ayrıştırır (sıkıştırılmış arşiv boyutu sınırı ile sınırlanır). Başarısız çıkarmalarda arşiv silinmez; bu kontroller çıkarılan dosya içeriğinin işletim sistemi düzeyinde yalıtıldığı (sandbox) anlamına gelmez.
- **Harici AI Veri Gizliliği ve Kaynak Sınırları (`ctf ai analyze`):** AI analizi geçerli bir soru kökünü doğrular (`$HOME`, `/`, çalışma alanı kökü, kategori dizinleri ve ilgisiz git depolarını reddeder); korunan uygulama dosyalarını (`.ctf_config.json`, `.challenge.json`, `flags.csv`, `flag.txt`, `attempts.json`, `ctf_client.log`, `ctf_cache.db`), kimlik bilgisi dosyalarını/gizli dizinleri (`.env*`, `.git/`, `.ssh/`, anahtarlar/sertifikalar), sembolik/sabit bağlantıları ve sezgisel gizli veri eşleşmelerini hariç tutar (sezgisel tarama bilinmeyen her sırrı garanti edemez). Okumalar sınırlıdır (dosya başına `64 KiB`, toplam bağlam `256 KiB`, JSON yükü `384 KiB`, `50` dosya, `2.000` girdi, derinlik `16`); model keşfi ve üretimi sınırlıdır (`3` yedek deneme, `512 KiB` keşif / `1 MiB` yanıt, `90s` süre sınırı). Seçilen veriler yerel olarak önizlenir ve yalnızca açık onay sonrası (`--yes` veya etkileşimli onay; `--dry-run` tamamen çevrimdışıdır) `https://generativelanguage.googleapis.com` adresine (`x-goog-api-key` başlığı, yönlendirmeler reddedilir) gönderilir. Model çıktısı güvenilmeyen metin olarak kontrol karakterleri temizlenerek ve bağlantılar devre dışı bırakılarak gösterilir.
- **API Yeniden Deneme, Gönderim Sonuçları ve CSV/Geçmiş Sınırları:** CTFd API istekleri yönlendirmeleri devre dışı bırakır, çözümlenmiş JSON yanıtlarını sınırlar (`2 MiB` standart, `10 MiB` liste, `64 KiB` hata, JSON derinliği `64`), toplam işlem süresi uygular ve yalnızca idempotent `GET`/`HEAD`/`OPTIONS` istekleri için `1 + max_retries` deneme yapar (`POST` istekleri yeniden denenmez). `ctf submit` ve `ctf bulk` sonuçları normalize eder, uzak durum ile yerel `attempts.json` / `.challenge.json` kaydını ayırır ve çıkış kodlarını (`0` kabul/çözülmüş, `1` reddedilmiş/tümü yanlış/geçersiz girdi, `3` duraklatılmış/hız sınırı, `4` API hatası, `5` belirsiz) raporlar; `attempts.json` (`10 MiB`, `10.000` kayıt) ve toplu CSV (`1 MiB`, `2.000` satır, `500` kayıt) sınırları uygulanır.
- **Yapılandırma Tutarlılığı, Discord Gizliliği ve Sınırlı Writeup Dışa Aktarımı:** Açık `--env` seçimi eksik veya geçersiz olduğunda sessizce başka bir etkinliğe geçilmez; `ctf list --offline` API kimlik bilgileri olmadan etkinlik kimliğini çözer. `ctf set` tüm değerleri ve sayısal aralıkları atomik yazmadan önce doğrular; `discord_include_flag` (`false`) Discord bildirimlerinden flag spoiler alanını kaldırabilir. `ctf export writeups` sınırlı `os.scandir()` taraması, sembolik bağlantı/özel dosya reddi, bayt bütçeleri ve atomik (`0600`) yazma uygular.
- **İzleme İblisi ve Çevrimdışı Önbellek Güvenilirliği (`ctf watch`, `ctf sync --offline`, `ctf list --offline`):** `ctf watch` sembolik bağlantıları ve özel dosyaları reddeder, `flag.txt` okumalarını (`64 KiB`) ve kuyruk/tekilleştirme sınırlarını uygular, otomatik `POST` tekrarı yapmadan normalize edilmiş sonuçları kullanır ve görevleri sonlu sürede kapatır. `ctf sync --offline` ve `ctf list --offline` açık SQLite işlemleri/geri alma, `ctf_cache.db` dosya güvenliği, etkinlik kimliği doğrulaması, sonlu satır/bayt sınırları ve ağ/kimlik bilgisi gerektirmeyen salt okunur çevrimdışı listeleme sağlar. Etkin veya henüz diske aktarılmamış WAL, yazıcı kapanana veya yazma yetkili bir önbellek komutu kurtarma yapana kadar kilitli olarak bildirilir. Salt okunur erişim, boyutu sınırlı özel bir SQLite anlık görüntüsü kullanır. Çalışma alanı salt okunur olsa da geçici depolama alanı yazılabilir olmalıdır.
- **Çalışma Alanı Taşınabilirliği Gizliliği, Sınırlı Okumalar ve DayiStegoSolver Uyumluluğu:** `ctf export workspace` katı bir pozitif kapsam modeliyle `.challenge.json` içindeki gizli/flag anahtarlarını ayıklar; `.env*`, token'lar, parolalar, SQLite önbellekleri, `attempts.json`, ikili ekler ve sembolik/sabit bağlantıları hariç tutar, korunan üstveri alanlarında ve izinli Markdown belgelerinde (`README.md`, `notes.md`, `writeup.md`, `solution.md`) bilinen çalışma alanı değerlerini ve sır kalıplarını maskeler. Kendi yapılandırmasına sahip iç içe çalışma alanları üst pakete dahil edilmez. Üstverilerde ve Markdown belgelerinde başka sırlar kalabilir. Hedefi denetlemek ve dahil edilecek yolları paket yazmadan görmek için `--dry-run` kullanın. Paketi paylaşmadan önce arşiv içeriğini inceleyin. Belge okumaları `PortabilityLimits` (`2 MiB`/dosya, `20 MiB` toplam, `25 MiB` arşiv, `500` dosya) içinde artımlı olarak sınırlar. `ctf import workspace` manifest (`format_version = "1.0"`), SHA-256 ve çakışma doğrulaması sonrası hata durumunda yazılan dosyaları geri alır ve tamamlanamayan temizliği bildirir. DayiStegoSolver uyumluluğu yalnızca salt okunur yerel `report-v1.json` özetleriyle sınırlıdır. Özette hedef ve kaynak rapor için yalnızca dosya adları gösterilir, özet değerinin biçimi doğrulanır ve bilinen flag değerleri ile kimlik bilgisi kalıpları üstveriden çıkarılır.
- **Dışa aktarma hedefinin korunması.** Paket, POSIX sistemlerinde `0600` izinli geçici bir dosyaya yazılır ve yayınlanmadan önce hedef dizin doğrulanır. Dizin tanıtıcısı destekleyen platformlarda hazırlama, yayınlama ve temizleme işlemleri özgün dizine bağlı kalır. `--overwrite` kullanmak için hedefin `.tar.gz` veya `.tgz` uzantılı olması gerekir. Yerel profil kayıt dosyası, ortam dosyaları, çalışma alanı yapılandırması, önbellek verileri, günlükler ve izinli belgeler korunur.
- **İçe aktarma gereksinimleri ve kesintiler.** Uygulamalı içe aktarma, sabit bağlantı (hardlink) destekleyen bir dosya sistemi ve açık dizin tanıtıcılarına göre işlem yapabilen bir platform gerektirir. Çalışma alanı ayarları, etkinlik URL’leri ve soru üstverileri taşınabilir biçime göre doğrulanır. Önizleme ve canlı içe aktarma, etkinlik yapılandırması hedefinin sınırını denetlerken planlanan dosyaları ve yeni dizinleri sayar. İçe aktarma, iç içe bir hedef çalışma alanına giren yolları reddeder ve Discord bildirimlerinde flag paylaşımını kapatan açık ayarı korur. Yayınlama öncesinde dizin tanıtıcıları ayrılır ve yeterli sayıda tanıtıcı açılamazsa hata bildirilir. Dosyalar mevcut dosyaların üzerine yazılmadan tek tek aktarılır ve çalışma alanı yapılandırması en son yerleştirilir. Yayınlama başladıktan sonra işlem aniden sonlanırsa geçici dizinde kalabilen `recovery.json`, planlanan yolları, dosya kimliklerini ve sağlama toplamlarını içerir. Tam bir kopya oluşturmak için özgün paketi yeni bir hedefe aktarın. İçe aktarma, mevcut bir etkinliğin altına yapılandırma veya soru üstverisi yazmayı ve yalnızca soru üstverisi içeren bir paketi mevcut bir etkinliğe aktarmayı reddeder. Başka bir yerel süreç son doğrulamadan sonra çalışma alanı yapılandırmasını değiştirebilir. İçe aktarım sırasında eşzamanlı çalışma alanı değişikliklerini duraklatın. Etkinlik yapılandırması içe aktarılırken hedefte doğrulanmamış soru üstverisi veya mevcut deneme geçmişi bulunmamalıdır. İçe aktarılan soru kimlikleri yerel incelemede kullanılabilir. Arşivdeki etkinlik adresi, içerdiği soru kimliklerini doğrulamaz. İçe aktarılan bir soruyu göndermek, eklerini indirmek veya ipuçlarını listelemek için `--id` ile seçin. İzleme içe aktarılan kimlikleri atlar. Açıkça seçilen bir ortam üzerinden elle gönderim, yalnızca seçilen etkinlik çalışma alanının etkinliğiyle veya bağımsız soru için içe aktarma sırasında kaydedilen etkinlik adresiyle eşleşirse yerel soru ve deneme kayıtlarını günceller. Etkinlik tanımlamayan eski çalışma alanlarında varsayılan ortam veya süreçteki `CTF_URL` bu eşleşmeyi sağlayabilir. Çalışma alanı etkinlik adresi belirtmiyorsa, mevcut soru bağı eşleştiğinde açık kimlikle yapılan gönderim yerel kayıtları güncelleyebilir. Eski bağımsız bir soruda, varsayılan keşfin kullandığı aynı yerel `.env` dosyasını seçmek yerel kayıtları güncellemeye izin verir. Paket dışa aktarımı maskeleme ve eski etkinlik adresini bulma amacıyla kaynak çalışma alanının kökündeki normal `.env` dosyasını, yapılandırma yükleyicisinin 1 MiB sınırı içinde okuyabilir. Çalışma alanı dışa ve içe aktarımı, taşınabilir yapılandırmada `discord_include_flag=false` ayarını kullanır. Böylece tercih dışlanan bir ortam dosyasında olsa da gizlilik korunur. Ortam dosyaları ve kimlik bilgileri pakete alınmaz. Kaynak `.env` dışlanır veya okunamazsa dışa aktarmadan önce kaynak çalışma alanı yapılandırmasında `discord_include_flag=false` ayarını belirtin. Dotenv değerleri toplamda 1.048.576 karaktere kadar genişletilir. Maskelemenin ayrı bir işlem sınırı vardır. Önizleme ve canlı dışa aktarma bu iki sınırdan biri aşıldığında durur. `DISCORD_INCLUDE_FLAG=off` yazıldığında bu tercih için genişletme gerekmez. Bağımsız bir dizinden dışa aktarımda bu tercihi taşımak için kaynak çalışma alanı yapılandırması gerekir. Var olan eski yapılandırmada etkinlik adresi yoksa dışa aktarma, kökteki `.env` dosyasından geçerli etkinlik adresini koruyabilir. Okunabilir kök dosyada `CTF_URL` belirtilmemişse süreçteki değer etkinlik adresini sağlayabilir. İçe aktarma, mevcut soru bağını yalnızca geri yüklenen çalışma alanının etkinliğiyle eşleştiğinde korur. Doğrulanmamış sorular incelenebilir ve gönderim sonucunda yerel kayıtları güncellenmez. İzleme, kimlik bilgileri açıkça seçilen bir ortamdan gelse de çalışma alanının Discord bildirimlerine flag eklememe tercihini uygular. Geri yüklemeden sonra izleme, geçerli dizindeki aynı etkinliğe ait `.env` dosyasından varsayılan kimlik bilgilerini alabilir. Bir soru dizininden çalışırken dosyayı `--env` ile de seçebilirsiniz. Her iki seçimde de izleme çalışma alanının flag paylaşmama tercihini uygular.

---
**Lisans:** MIT  
**Geliştirici:** [MacallanTheRoot](https://github.com/MacallanTheRoot)
