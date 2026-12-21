import type { Locale } from "./i18n";
import demos from "./terminal-demos.json";

export interface TerminalDemoEntry {
  id: string;
  label: Record<Locale, string>;
  category: Record<Locale, string>;
  command: string;
  exitCode: number;
  lines: string[];
}

function localizeDemos(locale: Locale): TerminalDemoEntry[] {
  return demos.map((demo) => ({
    id: demo.id,
    label: demo.label,
    category: demo.category,
    command: locale === "tr" ? demo.trCommand ?? demo.command : demo.command,
    exitCode: demo.exitCode,
    lines: Array.isArray(demo.lines) ? demo.lines : demo.lines[locale],
  }));
}

export const TERMINAL_DEMOS = {
  en: localizeDemos("en"),
  tr: localizeDemos("tr"),
};
