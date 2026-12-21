import * as React from "react";
import { Search } from "lucide-react";
import { COPY, type Locale } from "@/data/i18n";
import {
  COMMAND_BEHAVIOR, GENERATED_COMMANDS, NETWORK_COMMANDS, ROOT_PARAMS, SUBCOMMAND_SUMMARIES,
  type GeneratedParam,
} from "@/data/commands.i18n";

function optionSyntax(param: GeneratedParam): string {
  const value = param.choices.length ? param.choices.join("|") : param.value;
  if (param.kind === "argument") return param.required ? value : `[${value}]`;
  return [param.opts.join(", "), value].filter(Boolean).join(" ");
}

function OptionList({ params }: { params: GeneratedParam[] }) {
  return (
    <ul className="flex flex-wrap gap-2 font-mono text-xs text-[#C0C0C6]">
      {params.map((param) => (
        <li key={param.name} className="max-w-full border border-white/10 px-2 py-1 wrap-anywhere">
          {optionSyntax(param)}{param.multiple && " …"}
        </li>
      ))}
    </ul>
  );
}

interface CommandFilterProps {
  locale: Locale;
}

export function CommandFilter({ locale }: CommandFilterProps) {
  const t = COPY[locale];
  const isTr = locale === "tr";
  const [copyStatus, setCopyStatus] = React.useState({ command: "", success: false });

  const copyExample = async (command: string) => {
    try {
      await navigator.clipboard.writeText(command);
      setCopyStatus({ command, success: true });
    } catch {
      setCopyStatus({ command, success: false });
    }
  };
  const [query, setQuery] = React.useState("");
  const [selectedCat, setSelectedCat] = React.useState("ALL");

  const categories = React.useMemo(() => {
    const set = new Set<string>();
    GENERATED_COMMANDS.forEach((c) => set.add(c.category[locale]));
    return Array.from(set);
  }, [locale]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return GENERATED_COMMANDS.filter((c) => {
      if (selectedCat !== "ALL" && c.category[locale] !== selectedCat) {
        return false;
      }
      if (!q) return true;
      const commandParts = [c, ...c.subcommands].flatMap((cmd) => [
        `ctf ${cmd.name}`, ...cmd.params.flatMap((param) => param.opts),
      ]);
      return (
        commandParts.some((part) => part.toLowerCase().includes(q)) ||
        c.summary[locale].toLocaleLowerCase(locale).includes(query.trim().toLocaleLowerCase(locale))
      );
    });
  }, [query, selectedCat, locale]);

  return (
    <div>
      <div className="flex flex-col md:flex-row gap-3 mb-6">
        <div className="flex-1 border border-[rgba(234,234,234,0.14)] bg-[#141414] flex items-center focus-within:outline-2 focus-within:outline-[#FF8B42] focus-within:outline-offset-2">
          <Search className="size-4 text-[#8E8E98] ml-3.5 shrink-0" aria-hidden="true" />
          <label htmlFor="cmd-filter-input" className="sr-only">
            {t.subpages.commandsSearchPlaceholder}
          </label>
          <input
            id="cmd-filter-input"
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t.subpages.commandsSearchPlaceholder}
            className="w-full bg-transparent px-3 py-2.5 text-sm text-[#EAEAEA] placeholder:text-[#8E8E98] focus:outline-none"
          />
        </div>

        <label htmlFor="cmd-category-select" className="sr-only">
          {t.subpages.commandsAllCategories}
        </label>
        <select
          id="cmd-category-select"
          value={selectedCat}
          onChange={(e) => setSelectedCat(e.target.value)}
          className="border border-[rgba(234,234,234,0.14)] bg-[#141414] text-sm text-[#EAEAEA] px-3.5 py-2.5 min-h-11"
        >
          <option value="ALL">{t.subpages.commandsAllCategories}</option>
          {categories.map((cat) => (
            <option key={cat} value={cat}>
              {cat}
            </option>
          ))}
        </select>
      </div>

      <div className="sr-only" aria-live="polite">
        {filtered.length === 0
          ? t.subpages.commandsEmpty
          : t.subpages.commandsResultsStatus.replace("{count}", String(filtered.length))}
      </div>

      <details className="border-y border-white/10 mb-5 py-3">
        <summary className="cursor-pointer text-sm text-[#A1A1AA] min-h-6">
          {isTr ? "Genel seçenekler · ctf [SEÇENEKLER] KOMUT" : "Global options · ctf [OPTIONS] COMMAND"}
        </summary>
        <div className="pt-3">
          <OptionList params={ROOT_PARAMS} />
          <p className="mt-2 text-xs text-[#A1A1AA]">
            {isTr ? "Yardım için -h veya --help kullanın." : "Use -h or --help for command help."}
          </p>
        </div>
      </details>

      {filtered.length === 0 ? (
        <p className="border border-white/10 bg-[#141414] p-8 text-center text-sm text-[#A1A1AA]">
          {t.subpages.commandsEmpty}
        </p>
      ) : (
        <ul className="border-y border-white/10 divide-y divide-white/10">
          {filtered.map((c) => {
            const behavior = COMMAND_BEHAVIOR[c.name]?.[locale] ??
              (NETWORK_COMMANDS.has(c.name)
                ? (isTr ? "CTFd bağlantısı gerekir." : "Requires a CTFd connection.")
                : (isTr ? "Yerel çalışır." : "Runs locally."));
            const copied = copyStatus.command === c.example && copyStatus.success;
            return (
              <li key={c.name} id={`cmd-${c.name}`} className="scroll-mt-24 py-5 px-3 sm:px-5 bg-[#141414]">
                <div className="grid gap-3 sm:grid-cols-[minmax(145px,0.4fr)_1fr]">
                  <div>
                    <h2 className="font-mono text-[#FF8B42] font-semibold">ctf {c.name}</h2>
                    <p className="text-xs mt-1 text-[#A1A1AA]">{c.category[locale]}</p>
                  </div>
                  <div className="min-w-0">
                    <p className="text-sm text-[#EAEAEA]">{c.summary[locale]}</p>
                    <p className="mt-1 text-xs text-[#A1A1AA]">{behavior}</p>
                    <div className="mt-3 flex items-center justify-between gap-3 bg-[#0C0C0C] border border-white/10 py-1 pl-3 pr-1">
                      <code className="min-w-0 wrap-anywhere text-xs text-[#EAEAEA]">{c.example}</code>
                      <button
                        type="button"
                        onClick={() => void copyExample(c.example)}
                        aria-label={`${t.workbench.copy} · ${c.example}`}
                        className="shrink-0 border border-white/15 px-2 min-h-9 text-xs hover:border-[#FF8B42] cursor-pointer"
                      >
                        {copied ? t.workbench.copied : t.hero.copyCmd}
                      </button>
                    </div>
                    {copyStatus.command === c.example && !copyStatus.success && (
                      <p className="mt-2 text-xs text-[#FF8B42]">{t.workbench.copyFailed}</p>
                    )}
                    {(c.params.length > 0 || c.subcommands.length > 0) && (
                      <details className="mt-3">
                        <summary className="cursor-pointer text-xs text-[#A1A1AA] min-h-6">
                          {c.subcommands.length ? (isTr ? "Alt komutlar ve seçenekler" : "Subcommands and options") : t.subpages.colFlags}
                        </summary>
                        <div className="mt-2">
                          <OptionList params={c.params} />
                          {c.subcommands.map((sub) => (
                            <div key={sub.name} className="border-l border-white/15 pl-3 mb-3 last:mb-0">
                              <code className="text-sm text-[#FF8B42]">ctf {sub.name}</code>
                              <p className="my-1 text-xs text-[#A1A1AA]">{SUBCOMMAND_SUMMARIES[sub.name]?.[locale]}</p>
                              <OptionList params={sub.params} />
                            </div>
                          ))}
                        </div>
                      </details>
                    )}
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      )}
      <div className="sr-only" aria-live="polite">
        {copyStatus.command && (copyStatus.success ? t.workbench.liveCopied : t.workbench.copyFailed)}
      </div>
    </div>
  );
}
