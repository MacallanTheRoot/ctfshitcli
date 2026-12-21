import * as React from "react";
import { Menu, X, Terminal, ArrowUpRight } from "lucide-react";
import { COPY, type Locale } from "@/data/i18n";
import { cn, withBase } from "@/lib/utils";

interface SiteHeaderProps {
  locale: Locale;
  routeSuffix?: string;
}

export function SiteHeader({ locale, routeSuffix = "" }: SiteHeaderProps) {
  const t = COPY[locale];
  const [scrolled, setScrolled] = React.useState(false);
  const [menuOpen, setMenuOpen] = React.useState(false);
  const menuBtnRef = React.useRef<HTMLButtonElement>(null);
  const firstDrawerLinkRef = React.useRef<HTMLAnchorElement>(null);

  React.useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 24);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  React.useEffect(() => {
    if (!menuOpen) return;
    firstDrawerLinkRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setMenuOpen(false);
        menuBtnRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [menuOpen]);

  const homePath = locale === "en" ? withBase("/") : withBase("/tr/");
  const switchLocalePath =
    locale === "en"
      ? withBase(routeSuffix ? `/tr/${routeSuffix}/` : "/tr/")
      : withBase(routeSuffix ? `/${routeSuffix}/` : "/");

  const keepSectionOnLocaleSwitch = (event: React.MouseEvent<HTMLAnchorElement>) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    const workbench = document.getElementById("workbench");
    const bounds = workbench?.getBoundingClientRect();
    const section = bounds && bounds.top < window.innerHeight * 0.55 && bounds.bottom > 80
      ? "#workbench"
      : window.location.hash;
    if (section) {
      event.preventDefault();
      window.location.assign(switchLocalePath + section);
    }
  };

  const route = (slug: string) =>
    locale === "en" ? withBase(`/${slug}/`) : withBase(`/tr/${slug}/`);

  const navItems = [
    { key: "features", label: t.nav.features, href: route("features") },
    { key: "architecture", label: t.nav.architecture, href: route("architecture") },
    { key: "commands", label: t.nav.commands, href: route("commands") },
    { key: "docs", label: t.nav.docs, href: route("docs") },
    { key: "faq", label: t.nav.faq, href: route("faq") },
  ];

  const installHref = route("install");

  const isActive = (key: string) =>
    routeSuffix === key || routeSuffix.startsWith(`${key}/`);

  return (
    <header
      className={cn(
        "fixed top-0 inset-x-0 z-50 border-b transition-colors duration-200",
        scrolled
          ? "bg-[#0C0C0C]/92 backdrop-blur-md border-[rgba(234,234,234,0.12)]"
          : "bg-[#0C0C0C]/55 backdrop-blur-sm border-[rgba(234,234,234,0.06)]"
      )}
    >
      <div className="mx-auto max-w-[1360px] safe-px h-16 flex items-center justify-between gap-4">
        <a
          href={homePath}
          aria-current={routeSuffix === "" ? "page" : undefined}
          className="inline-flex items-center gap-2.5 text-[#EAEAEA] hover:text-white transition-colors shrink-0"
        >
          <span className="size-7 rounded-[2px] border border-[rgba(255,90,31,0.45)] bg-[#141414] inline-flex items-center justify-center">
            <Terminal className="size-3.5 text-[#FF5A1F]" strokeWidth={1.75} aria-hidden="true" />
          </span>
          <span className="font-semibold tracking-[-0.02em] text-base">CtfShitCli</span>
          <span className="hidden min-[360px]:inline font-mono text-[11px] text-[#8E8E98] border border-[rgba(234,234,234,0.12)] px-1.5 py-0.5 rounded-[2px] tabular-nums">
            v3.0.0
          </span>
        </a>

        <nav aria-label={t.nav.ariaPrimary} className="hidden lg:flex items-center gap-6">
          {navItems.map((item) => {
            const active = isActive(item.key);
            return (
              <a
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={cn(
                  "text-sm transition-colors py-2 whitespace-nowrap",
                  active
                    ? "text-[#FF8B42] font-medium"
                    : "text-[#A1A1AA] hover:text-[#EAEAEA]"
                )}
              >
                {item.label}
              </a>
            );
          })}
        </nav>

        <div className="hidden lg:flex items-center gap-2.5 shrink-0">
          <a
            href={switchLocalePath}
            onClick={keepSectionOnLocaleSwitch}
            hrefLang={locale === "en" ? "tr" : "en"}
            className="font-mono text-xs text-[#A1A1AA] hover:text-[#EAEAEA] border border-[rgba(234,234,234,0.14)] bg-[#141414] hover:border-[rgba(255,90,31,0.40)] px-3 min-h-9 inline-flex items-center rounded-[2px] transition-colors"
            aria-label={t.nav.ariaSwitchLang}
          >
            {t.langLabel}
          </a>
          <a
            href="https://github.com/MacallanTheRoot/ctfshitcli"
            target="_blank"
            rel="noopener noreferrer"
            className="text-xs font-medium text-[#EAEAEA] border border-[rgba(234,234,234,0.16)] bg-[#141414] hover:bg-[#191919] px-3.5 min-h-9 inline-flex items-center gap-1.5 rounded-[2px] transition-colors"
          >
            {t.nav.github}
            <ArrowUpRight className="size-3.5 text-[#A1A1AA]" aria-hidden="true" />
          </a>
          <a
            href={installHref}
            aria-current={isActive("install") ? "page" : undefined}
            className="text-xs font-semibold text-[#0C0C0C] bg-[#FF5A1F] hover:bg-[#FF8B42] px-4 min-h-9 inline-flex items-center rounded-[2px] transition-colors"
          >
            {t.nav.install}
          </a>
        </div>

        <div className="flex lg:hidden items-center gap-2">
          <a
            href={switchLocalePath}
            onClick={keepSectionOnLocaleSwitch}
            hrefLang={locale === "en" ? "tr" : "en"}
            aria-label={t.nav.ariaSwitchLang}
            className="font-mono text-xs text-[#A1A1AA] border border-[rgba(234,234,234,0.14)] bg-[#141414] px-3 min-h-11 inline-flex items-center rounded-[2px]"
          >
            {t.langLabel}
          </a>
          <button
            ref={menuBtnRef}
            type="button"
            onClick={() => setMenuOpen((v) => !v)}
            aria-expanded={menuOpen}
            aria-controls="mobile-nav-drawer"
            aria-label={menuOpen ? t.nav.menuClose : t.nav.menuOpen}
            className="size-11 inline-flex items-center justify-center border border-[rgba(234,234,234,0.14)] bg-[#141414] text-[#EAEAEA] rounded-[2px]"
          >
            {menuOpen ? (
              <X className="size-5" aria-hidden="true" />
            ) : (
              <Menu className="size-5" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      {menuOpen && (
        <nav
          id="mobile-nav-drawer"
          aria-label={t.nav.ariaPrimary}
          className="lg:hidden border-t border-[rgba(234,234,234,0.10)] bg-[#0C0C0C]/98 safe-px py-4 flex flex-col gap-1"
        >
          {navItems.map((item, idx) => (
            <a
              key={item.href}
              ref={idx === 0 ? firstDrawerLinkRef : undefined}
              href={item.href}
              aria-current={isActive(item.key) ? "page" : undefined}
              onClick={() => setMenuOpen(false)}
              className={cn(
                "min-h-11 px-3 flex items-center text-sm rounded-[2px]",
                isActive(item.key)
                  ? "bg-[rgba(255,90,31,0.12)] text-[#FF8B42]"
                  : "text-[#EAEAEA] hover:bg-[#141414]"
              )}
            >
              {item.label}
            </a>
          ))}
          <div className="pt-3 mt-2 border-t border-[rgba(234,234,234,0.10)] flex flex-wrap gap-2">
            <a
              href={installHref}
              onClick={() => setMenuOpen(false)}
              className="flex-1 min-h-11 inline-flex items-center justify-center bg-[#FF5A1F] text-[#0C0C0C] font-semibold text-sm rounded-[2px] px-4"
            >
              {t.nav.install}
            </a>
            <a
              href="https://github.com/MacallanTheRoot/ctfshitcli"
              target="_blank"
              rel="noopener noreferrer"
              className="flex-1 min-h-11 inline-flex items-center justify-center border border-[rgba(234,234,234,0.16)] bg-[#141414] text-[#EAEAEA] text-sm rounded-[2px] px-4 gap-1.5"
            >
              {t.nav.github}
              <ArrowUpRight className="size-4" aria-hidden="true" />
            </a>
          </div>
        </nav>
      )}
    </header>
  );
}
