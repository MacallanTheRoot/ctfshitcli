import type { APIRoute } from "astro";
import { DOC_PAGES } from "../data/docs";
import { withBase } from "../lib/utils";

export const GET: APIRoute = ({ site }) => {
  const suffixes = site ? [
    "",
    "features",
    "architecture",
    "commands",
    "docs",
    ...DOC_PAGES.map((d) => `docs/${d.slug}`),
    "install",
    "faq",
  ] : [];

  const urls = suffixes
    .map((suffix) => {
      const enLoc = new URL(withBase(suffix ? `/${suffix}/` : "/"), site).toString();
      const trLoc = new URL(withBase(suffix ? `/tr/${suffix}/` : "/tr/"), site).toString();
      return [
        `  <url>\n    <loc>${enLoc}</loc>\n    <xhtml:link rel="alternate" hreflang="en" href="${enLoc}"/>\n    <xhtml:link rel="alternate" hreflang="tr" href="${trLoc}"/>\n  </url>`,
        `  <url>\n    <loc>${trLoc}</loc>\n    <xhtml:link rel="alternate" hreflang="en" href="${enLoc}"/>\n    <xhtml:link rel="alternate" hreflang="tr" href="${trLoc}"/>\n  </url>`,
      ].join("\n");
    })
    .join("\n");

  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${urls}\n</urlset>\n`;

  return new Response(xml, {
    headers: { "Content-Type": "application/xml; charset=utf-8" },
  });
};
