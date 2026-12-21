import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const playwright = require(process.env.PLAYWRIGHT_MODULE_PATH || "playwright");
const base = process.env.E2E_BASE_URL || "http://127.0.0.1:8784/ctfshitcli/";
const viewports = [
  [320, 568], [360, 800], [390, 844], [412, 915], [768, 1024],
  [1024, 768], [1366, 768], [1440, 900], [1920, 1080], [2560, 1440],
];
const engine = process.env.E2E_ENGINE || "chromium";
const executablePath = process.env.E2E_EXECUTABLE_PATH || process.env.CHROMIUM_EXECUTABLE_PATH;
const browser = await playwright[engine].launch({
  executablePath,
  headless: true,
  ...(engine === "chromium" ? { args: process.env.E2E_HARDWARE_WEBGL === "1"
      ? ["--enable-gpu", "--ozone-platform=x11", "--use-gl=angle", "--use-angle=gl"]
      : ["--use-angle=swiftshader", "--enable-unsafe-swiftshader"] } : {}),
});
const errors = [];
const checks = [];
const action = (root, name) => root.locator(`[data-term-action="${name}"]`);
const fallbackSurface = (page) => page.locator("#workbench [data-playback-state]:visible");
const watch = (page) => {
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (msg) => { if (msg.type() === "error") errors.push(msg.text()); });
  page.on("response", (response) => {
    if (response.url().startsWith(base) && response.status() >= 400) {
      errors.push(`${response.status()} ${response.url()}`);
    }
  });
};
async function load(page, route = "") {
  const response = await page.goto(new URL(route, base).href);
  assert.ok([200, 304].includes(response.status()), `${route}: ${response.status()}`);
  await page.waitForFunction(() => !document.querySelector("astro-island[client=load][ssr]"));
  await page.locator("h1").waitFor();
}
async function state(page, selector, name) {
  await page.waitForFunction(([s, n]) => document.querySelector(s)?.dataset.playbackState === n, [selector, name], { timeout: 15000, polling: 100 });
}

try {
  const context = await browser.newContext({
    reducedMotion: "reduce",
    viewport: { width: 390, height: 844 },
    ...(engine === "chromium" ? { permissions: ["clipboard-read", "clipboard-write"] } : {}),
  });
  const page = await context.newPage();
  watch(page);

  await load(page, "tr/#workbench");
  assert.equal(await page.locator("html").getAttribute("lang"), "tr");
  assert.ok(await page.locator("#workbench").evaluate((el) => {
    const top = el.getBoundingClientRect().top;
    return top >= 0 && top < 170;
  }));
  const terminal = fallbackSurface(page);
  await terminal.getByRole("combobox").selectOption({ label: "Takım istatistikleri" });
  await action(terminal, "play").press("Enter");
  await state(page, "#workbench [data-playback-state]", "completed");
  assert.match(await terminal.locator("pre").innerText(), /350\/500/);
  assert.equal(await action(terminal, "replay").evaluate((el) => el === document.activeElement), true);
  await action(terminal, "replay").press("Enter");
  await state(page, "#workbench [data-playback-state]", "completed");
  await action(terminal, "reset").press("Enter");
  await state(page, "#workbench [data-playback-state]", "reset");
  if (engine === "chromium") {
    await action(terminal, "copy").click();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), "ctf --lang tr stats");
  }

  await action(terminal, "expand").press("Enter");
  await page.getByRole("dialog").waitFor();
  await page.keyboard.press("Escape");
  await page.getByRole("dialog").waitFor({ state: "hidden" });
  assert.equal(await action(terminal, "expand").evaluate((el) => el === document.activeElement), true);
  const drawerToggle = page.locator('button[aria-controls="mobile-nav-drawer"]');
  await drawerToggle.press("Enter");
  await page.locator("#mobile-nav-drawer").waitFor();
  await page.keyboard.press("Escape");
  assert.equal(await drawerToggle.getAttribute("aria-expanded"), "false");
  assert.equal(await drawerToggle.evaluate((el) => el === document.activeElement), true);
  assert.equal(await page.locator("canvas").count(), 0);
  assert.equal((await page.evaluate(() => performance.getEntriesByType("resource")
    .filter(({ name }) => /DesktopMotion|ThreeCanvasInner|\.glb(?:\?|$)/.test(name)))).length, 0);
  checks.push("mobile anchor, keyboard, drawer, replay/reset, modal focus, reduced-motion isolation");
  if (engine === "chromium") checks.push("clipboard copy");

  await load(page, "tr/commands/");
  const search = page.getByRole("searchbox");
  await search.fill("DAYI");
  await page.locator("#cmd-report").waitFor();
  await search.fill("--dry-run");
  await page.locator("#cmd-export").waitFor();
  await search.fill("this-will-not-match");
  await page.getByText("Geçerli filtreyle eşleşen komut yok.", { exact: true }).first().waitFor({ state: "attached" });
  await load(page, "tr/docs/");
  await page.getByRole("searchbox").fill("ÇEVRİMDIŞI");
  await page.locator("a[href$='/docs/offline/']").filter({ hasText: "BELGE" }).waitFor();
  await load(page, "tr/docs/reports/#dayi-report");
  assert.match(await page.locator("#dayi-report").innerText(), /report-v1\.json/);
  await load(page, "tr/install/");
  await page.getByRole("heading", { name: "Windows PowerShell" }).waitFor();
  await load(page, "tr/faq/");
  await page.locator("details summary").first().press("Enter");
  assert.equal(await page.locator("details").first().getAttribute("open"), "");
  checks.push("command/options search, localized docs search, deep link, install, FAQ");

  for (const lang of ["en", "tr"]) {
    await load(page, lang === "tr" ? "tr/" : "");
    for (const [width, height] of viewports) {
      await page.setViewportSize({ width, height });
      await page.evaluate(() => new Promise((resolve) => {
        requestAnimationFrame(() => requestAnimationFrame(resolve));
      }));
      const metrics = await page.evaluate(() => ({
        htmlWidth: document.documentElement.scrollWidth,
        bodyWidth: document.body.scrollWidth,
        headings: document.querySelectorAll("h1").length,
        lang: document.documentElement.lang,
      }));
      assert.equal(metrics.headings, 1);
      assert.equal(metrics.lang, lang);
      assert.ok(metrics.htmlWidth <= width && metrics.bodyWidth <= width, `${lang} ${width}×${height} ${JSON.stringify(metrics)}`);
    }
  }
  await page.getByRole("navigation", { name: "Birincil gezinme" }).getByRole("link", { name: "Özellikler" }).click();
  await page.waitForURL("**/tr/features/");
  checks.push("all 10 viewports in both languages, live resize and desktop navigation");

  if (process.env.AXE_MODULE_PATH) {
    const axeSource = require(process.env.AXE_MODULE_PATH).source;
    await page.setViewportSize({ width: 320, height: 568 });
    for (const route of ["tr/#workbench", "tr/commands/", "tr/install/", "tr/docs/reports/", "tr/features/", "tr/architecture/", "tr/faq/"]) {
      await load(page, route);
      await page.evaluate(axeSource);
      const violations = await page.evaluate(async () => (await window.axe.run({
        runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"] },
      })).violations.map(({ id, nodes }) => ({ id, nodes: nodes.map(({ target }) => target) })));
      assert.deepEqual(violations, [], route);
    }
    checks.push("axe WCAG 2.2 A/AA-tagged mobile checks on 7 routes");
  }
  await context.close();
  console.log(`${engine}: navigation, content, responsiveness and accessibility checks complete`);

  if (engine === "chromium") {
    const mobile = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const page = await mobile.newPage();
    watch(page);
    await load(page, "#workbench");
    const terminal = fallbackSurface(page);
    const select = terminal.getByRole("combobox");
    await select.selectOption({ label: "Workspace transfer" });
    await action(terminal, "play").click();
    await select.selectOption({ label: "Offline search" });
    await action(terminal, "play").click();
    await select.selectOption({ label: "Team statistics" });
    await action(terminal, "play").click();
    await state(page, "#workbench [data-playback-state]", "typing");
    await page.locator("#workbench a[hreflang=tr]").click();
    await page.waitForURL("**/tr/#workbench");
    await state(page, "#workbench [data-playback-state]", "paused");
    await action(fallbackSurface(page), "resume").click();
    await state(page, "#workbench [data-playback-state]", "completed");
    assert.match(await fallbackSurface(page).locator("pre").innerText(), /Tamamlama/);
    assert.doesNotMatch(await fallbackSurface(page).locator("pre").innerText(), /Dry run|Paper Map/);
    await page.reload();
    await state(page, "#workbench [data-playback-state]", "completed");
    checks.push("rapid switch without stale output, locale switch mid-playback, resume, refresh");
    await mobile.close();
    console.log("chromium: language and playback persistence checks complete");

    const modelContext = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const modelPage = await modelContext.newPage();
    watch(modelPage);
    await load(modelPage);
    if (process.env.E2E_SKIP_WEBGL !== "1") {
      await modelPage.waitForFunction(() => window.__CTFSHITCLI_STAGE__?.getState().firstFrameRendered, undefined, { timeout: 40000, polling: 150 });
      const modelState = () => modelPage.evaluate(() => ({
        ...window.__CTFSHITCLI_STAGE__.getState(),
        frames: window.__CTFSHITCLI_STAGE__.renderedFrames,
        renderer: window.__CTFSHITCLI_STAGE__.rendererInfo,
      }));
      const initial = await modelState();
      await modelPage.getByRole("link", { name: "Try the terminal" }).click();
      assert.equal(new URL(modelPage.url()).hash, "#workbench");
      const goToPlateau = () => modelPage.evaluate(() => {
        const track = document.querySelector(".experience-scroll-track");
        const top = track.getBoundingClientRect().top + window.scrollY;
        window.scrollTo(0, top + (track.offsetHeight - window.innerHeight) * 0.82);
      });
      const waitForBlend = (active) => modelPage.waitForFunction((active) => {
        const stage = window.__CTFSHITCLI_STAGE__?.getState();
        if (!stage) return false;
        return active
          ? stage.interactiveBlend > 0.985 && stage.scrollProgress > 0.79 && stage.scrollProgress < 0.89
          : stage.interactiveBlend < 0.05;
      }, active, { timeout: 35000, polling: 150 });
      await waitForBlend(true);
      const overlay = modelPage.locator("[data-screen-overlay]");
      const projectedPress = async (control) => {
        await control.waitFor();
        const hit = await control.evaluate((element) => {
          const rect = element.getBoundingClientRect();
          const x = rect.left + rect.width / 2;
          const y = rect.top + rect.height / 2;
          return { x, y, aligned: element.contains(document.elementFromPoint(x, y)) };
        });
        assert.ok(hit.aligned, `Projected target is hit-testable at ${hit.x}, ${hit.y}`);
        await modelPage.mouse.click(hit.x, hit.y);
      };
      await projectedPress(overlay.getByRole("tab", { name: /Offline search/ }));
      await projectedPress(action(overlay, "play"));
      await state(modelPage, "[data-screen-overlay] [data-playback-state]", "completed");
      assert.match(await overlay.locator("pre").innerText(), /Paper Map/);
      const plateau = await modelState();
      assert.ok(plateau.scrollProgress > initial.scrollProgress && plateau.screenRect.width > 400);
      await projectedPress(modelPage.locator('[data-physical-button="power"]'));
      assert.ok(await overlay.locator("[data-monitor-standby]").isVisible());
      await projectedPress(modelPage.locator('[data-physical-button="power"]'));
      await modelPage.evaluate(() => window.scrollTo(0, 0));
      await waitForBlend(false);
      assert.equal(await overlay.getByRole("tab").count(), 0);
      await goToPlateau();
      await waitForBlend(true);
      assert.match(await overlay.locator("pre").innerText(), /Paper Map/);
      await modelPage.evaluate(() => window.__CTFSHITCLI_STAGE__.simulateContextLoss());
      await fallbackSurface(modelPage).getByRole("tab", { name: /Offline search/ }).waitFor();
      assert.match(await fallbackSurface(modelPage).locator("pre").innerText(), /Paper Map/);
      checks.push({ WebGL: "approach, projected controls, reverse, retained demo, context loss", renderer: plateau.renderer });
    }
    await modelContext.close();

    const noWebGL = await playwright.chromium.launch({
      executablePath, headless: true, args: ["--disable-webgl", "--disable-webgl2"],
    });
    try {
      const page = await noWebGL.newPage({ viewport: { width: 1366, height: 768 } });
      watch(page);
      await load(page, "#workbench");
      const terminal = fallbackSurface(page);
      await action(terminal, "play").click();
      await state(page, "#workbench [data-playback-state]", "completed");
      assert.equal(await page.locator("canvas").count(), 0);
      checks.push("desktop with WebGL disabled");
    } finally {
      await noWebGL.close();
    }
  }

  assert.deepEqual(errors, []);
  console.log(JSON.stringify({ engine, checks, errors, passed: true }, null, 2));
} finally {
  await browser.close();
}
