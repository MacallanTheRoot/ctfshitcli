import fs from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";

const WEBSITE_DIR = path.resolve(import.meta.dirname, "..");
const DIST_DIR = path.resolve(process.env.SITE_DIST_DIR || path.join(WEBSITE_DIR, "dist"));

function walkHtml(dir) {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walkHtml(p));
    else if (ent.name.endsWith(".html")) out.push(p);
  }
  return out;
}

const htmlFiles = walkHtml(DIST_DIR);
const errors = [];
const titles = new Map();
const canonicals = new Map();
let totalInternalLinks = 0;

for (const file of htmlFiles) {
  const rel = path.relative(DIST_DIR, file);
  const html = fs.readFileSync(file, "utf8");

  // 1. Check title
  const titleMatch = html.match(/<title>([^<]+)<\/title>/i);
  if (!titleMatch || !titleMatch[1].trim()) {
    errors.push({ file: rel, error: "Missing or empty <title>" });
  } else {
    const t = titleMatch[1].trim();
    if (titles.has(t)) {
      errors.push({ file: rel, error: `Duplicate <title> with ${titles.get(t)}: ${t}` });
    }
    titles.set(t, rel);
  }

  // 2. Preview builds have no public origin. Deployment builds validate it.
  if (rel !== "404.html") {
    const canMatch = html.match(/<link\s+rel="canonical"\s+href="([^"]+)"/i);
    const origin = process.env.CTFSHITCLI_SITE_ORIGIN;
    if (origin && !canMatch) {
      errors.push({ file: rel, error: "Missing canonical URL" });
    } else if (canMatch) {
      const c = canMatch[1];
      if (!origin || !c.startsWith(new URL("/ctfshitcli/", origin).href)) {
        errors.push({ file: rel, error: `Invalid canonical subpath: ${c}` });
      }
      if (canonicals.has(c)) {
        errors.push({ file: rel, error: `Duplicate canonical ${c}` });
      }
      canonicals.set(c, rel);
    }
  }

  // 3. Check forbidden leaks
  if (/127\.0\.0\.1|localhost|\/home\/macallan/i.test(html)) {
    errors.push({ file: rel, error: "Forbidden localhost or local path leak in built HTML" });
  }

  // 4. Desktop motion and the 3D asset belong only to the homepage.
  const isHome = rel === "index.html" || rel === "tr/index.html";
  if (!isHome && /DesktopMotion|ThreeCanvasInner|obsidian_terminal_v2\.glb/.test(html)) {
    errors.push({ file: rel, error: "Non-home route references desktop motion, 3D canvas or GLB" });
  }

  // 5. Verify every internal href/src under /ctfshitcli/ resolves to a real file
  const attrRx = /(?:href|src)="(\/ctfshitcli\/[^"]*|#[^"]+)"/g;
  let m;
  while ((m = attrRx.exec(html)) !== null) {
    totalInternalLinks += 1;
    const rawUrl = m[1];
    const [urlPath, hash] = rawUrl.split("#");
    if (rawUrl.startsWith("#")) {
      if (!html.includes(`id="${hash}"`)) errors.push({ file: rel, error: `Missing anchor ${rawUrl}` });
      continue;
    }
    const sub = urlPath.replace(/^\/ctfshitcli\//, "");
    let target = path.join(DIST_DIR, sub);
    if (sub === "" || urlPath.endsWith("/")) {
      target = path.join(DIST_DIR, sub, "index.html");
    }
    if (!fs.existsSync(target)) {
      errors.push({ file: rel, error: `Broken internal link/asset: ${rawUrl}` });
    } else if (hash && target.endsWith(".html")) {
      const targetHtml = fs.readFileSync(target, "utf8");
      if (!targetHtml.includes(`id="${hash}"`)) {
        errors.push({ file: rel, error: `Missing anchor #${hash} in ${urlPath}` });
      }
    }
  }
}

const bundleDir = path.join(DIST_DIR, "_astro");
const bundles = fs.readdirSync(bundleDir);
const assetSizes = {};
for (const [name, limit] of [["ExperienceShell", 23000], ["DesktopMotion", 55000], ["ThreeCanvasInner", 315000]]) {
  const chunks = bundles.filter((file) => file.startsWith(`${name}.`) && file.endsWith(".js"));
  const gzipBytes = chunks.reduce((sum, file) => sum + gzipSync(fs.readFileSync(path.join(bundleDir, file))).length, 0);
  assetSizes[`${name}GzipBytes`] = gzipBytes;
  if (!chunks.length || gzipBytes > limit) {
    errors.push({ file: "_astro", error: `${name} missing or over gzip budget (${gzipBytes}/${limit} bytes)` });
  }
}
const modelPath = "models/obsidian_terminal_v2.glb";
const modelFile = path.join(DIST_DIR, modelPath);
assetSizes.modelBytes = fs.existsSync(modelFile) ? fs.statSync(modelFile).size : 0;
if (!assetSizes.modelBytes || assetSizes.modelBytes > 500000) {
  errors.push({ file: modelPath, error: "Monitor model missing or over the 500 kB budget" });
}

const report = {
  htmlPageCount: htmlFiles.length,
  uniqueTitles: titles.size,
  uniqueCanonicals: canonicals.size,
  totalInternalLinksChecked: totalInternalLinks,
  assetSizes,
  errors,
  passed: errors.length === 0,
};

console.log(JSON.stringify(report, null, 2));
if (!report.passed) {
  process.exit(1);
}
