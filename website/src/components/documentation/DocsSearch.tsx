import * as React from "react";
import { Search } from "lucide-react";
import { COPY, type Locale } from "@/data/i18n";
import { DOC_PAGES } from "@/data/docs";
import { GENERATED_COMMANDS } from "@/data/commands.i18n";
import { withBase } from "@/lib/utils";

interface DocsSearchProps {
  locale: Locale;
}

export function DocsSearch({ locale }: DocsSearchProps) {
  const t = COPY[locale];
  const [query, setQuery] = React.useState("");

  const q = query.trim().toLocaleLowerCase(locale);
  const syntaxQuery = query.trim().toLowerCase();

  const matches = React.useMemo(() => {
    if (!q) return [];
    const docHits = DOC_PAGES.filter(
      (d) =>
        d.title[locale].toLocaleLowerCase(locale).includes(q) ||
        d.summary[locale].toLocaleLowerCase(locale).includes(q) ||
        d.sections.some((s) => s.heading[locale].toLocaleLowerCase(locale).includes(q))
    ).map((d) => ({
      kind: locale === "tr" ? "BELGE" : "DOC",
      title: d.title[locale],
      subtitle: d.summary[locale],
      href: withBase(locale === "en" ? `/docs/${d.slug}/` : `/tr/docs/${d.slug}/`),
    }));

    const cmdHits = GENERATED_COMMANDS.filter(
      (c) =>
        [c, ...c.subcommands].some((cmd) =>
          `ctf ${cmd.name}`.toLowerCase().includes(syntaxQuery) ||
          cmd.params.some((p) => p.opts.some((opt) => opt.toLowerCase().includes(syntaxQuery)))
        ) ||
        c.summary[locale].toLocaleLowerCase(locale).includes(q)
    ).map((c) => ({
      kind: "CLI",
      title: `ctf ${c.name}`,
      subtitle: c.summary[locale],
      href: withBase(locale === "en" ? `/commands/#cmd-${c.name}` : `/tr/commands/#cmd-${c.name}`),
    }));

    return [...docHits, ...cmdHits].slice(0, 8);
  }, [q, syntaxQuery, locale]);

  return (
    <div className="mb-8">
      <label htmlFor="docs-local-search" className="sr-only">
        {t.subpages.docsSearchPlaceholder}
      </label>
      <div className="relative border border-[rgba(234,234,234,0.14)] bg-[#141414] flex items-center focus-within:outline-2 focus-within:outline-[#FF8B42] focus-within:outline-offset-2">
        <Search className="size-4 text-[#8E8E98] ml-3.5 shrink-0" aria-hidden="true" />
        <input
          id="docs-local-search"
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={t.subpages.docsSearchPlaceholder}
          className="w-full bg-transparent px-3 py-3 text-sm text-[#EAEAEA] placeholder:text-[#8E8E98] focus:outline-none"
        />
      </div>

      <div className="sr-only" aria-live="polite">
        {q.length > 0
          ? matches.length === 0
            ? t.subpages.docsSearchEmpty
            : t.subpages.docsResultsStatus.replace("{count}", String(matches.length))
          : ""}
      </div>

      {q.length > 0 && (
        <div
          className="border border-t-0 border-[rgba(234,234,234,0.14)] bg-[#0C0C0C]"
        >
          {matches.length === 0 ? (
            <p className="p-4 text-sm text-[#8E8E98]">{t.subpages.docsSearchEmpty}</p>
          ) : (
            <ul className="divide-y divide-[rgba(234,234,234,0.08)]">
              {matches.map((m) => (
                <li key={`${m.kind}-${m.href}`}>
                  <a
                    href={m.href}
                    className="flex items-start gap-3 p-3.5 hover:bg-[#141414] transition-colors"
                  >
                    <span className="font-mono text-[11px] text-[#FF8B42] border border-[rgba(255,90,31,0.38)] px-1.5 py-0.5 shrink-0">
                      {m.kind}
                    </span>
                    <div className="min-w-0">
                      <div className="text-sm font-medium text-[#EAEAEA]">{m.title}</div>
                      <div className="text-xs text-[#A1A1AA] truncate">{m.subtitle}</div>
                    </div>
                  </a>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
