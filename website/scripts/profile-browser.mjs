import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || "playwright");
const url = process.env.PROFILE_URL || "http://127.0.0.1:8785/ctfshitcli/";
const mode = process.env.PROFILE_MODE || "hardware";
const mobile = mode === "mobile";
const reduced = mode === "reduced";
const hasStage = mode === "hardware" || mode === "software";
const adapter = ["--enable-gpu", "--ozone-platform=x11", "--use-gl=angle", "--use-angle=gl"];
const args = mode === "software" ? ["--use-angle=swiftshader", "--enable-unsafe-swiftshader"] :
  mode === "fallback" ? ["--disable-webgl", "--disable-webgl2"] : adapter;
const rounds = Number(process.env.PROFILE_RUNS || 1);
const options = { viewport: mobile ? { width: 390, height: 844 } : { width: 1366, height: 768 },
  deviceScaleFactor: 1, reducedMotion: reduced ? "reduce" : "no-preference" };

assert.ok(["hardware", "software", "mobile", "reduced", "fallback"].includes(mode));
assert.ok(Number.isInteger(rounds) && rounds > 0 && rounds <= 20);

const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_EXECUTABLE_PATH || undefined,
  headless: process.env.PROFILE_HEADED !== "1",
  args,
});

function summary(input) {
  const sorted = [...input].sort((a, b) => a - b);
  const at = (fraction) => sorted[Math.max(0, Math.ceil(sorted.length * fraction) - 1)];
  return input.length ? { count: input.length, p50: at(0.5), p95: at(0.95), max: sorted.at(-1) } : { count: 0 };
}

async function stageSnapshot(page) {
  return page.evaluate(() => {
    const stage = window.__CTFSHITCLI_STAGE__;
    const gl = document.querySelector("canvas")?.getContext("webgl2");
    const debug = gl?.getExtension("WEBGL_debug_renderer_info");
    return {
      mode: stage?.getState().webglMode,
      frames: stage?.renderedFrames,
      rendererInfo: stage?.rendererInfo,
      renderer: debug ? gl.getParameter(debug.UNMASKED_RENDERER_WEBGL) : null,
      canvasCount: document.querySelectorAll("canvas").length,
    };
  });
}

async function waitForPage(page) {
  await page.waitForFunction((hasStage) =>
    !document.querySelector("astro-island[client=load][ssr]") &&
      document.querySelector("[data-stage-mode]")?.getAttribute("data-stage-mode") !== "pending" &&
      (!hasStage || window.__CTFSHITCLI_STAGE__?.getState().firstFrameRendered),
  hasStage, { timeout: 60000, polling: 100 });
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  if (hasStage) {
    await page.waitForFunction(() => window.__CTFSHITCLI_STAGE__?.getState().activation >= 0.999,
      undefined, { timeout: 60000, polling: 100 });
  }
}

async function pageMetrics(cdp) {
  const { metrics } = await cdp.send("Performance.getMetrics");
  return Object.fromEntries(
    metrics.filter(({ name }) => ["TaskDuration", "ScriptDuration", "LayoutDuration", "JSHeapUsedSize", "Nodes", "JSEventListeners"].includes(name))
      .map(({ name, value }) => [name, value])
  );
}

async function sample(page, cdp, previous = {}) {
  const samples = await page.evaluate(() => {
    const entries = performance.getEntriesByType("resource");
    const bytes = (filter, key) => entries.filter(filter).reduce((sum, resource) => sum + resource[key], 0);
    const script = (resource) => /\.m?js(?:[?#]|$)/.test(resource.name);
    const navigation = performance.getEntriesByType("navigation")[0];
    return {
      ...window.__profilePerformance,
      fcp: performance.getEntriesByName("first-contentful-paint")[0]?.startTime ?? null,
      transferredBytes: navigation.transferSize + bytes(() => true, "transferSize"),
      jsBodyBytes: bytes(script, "encodedBodySize"),
      jsTransferBytes: bytes(script, "transferSize"),
      webglAssetRequests: entries.filter((resource) => /DesktopMotion|ThreeCanvasInner|\.glb(?:[?#]|$)/.test(resource.name)).length,
    };
  });
  const cdpMetrics = await pageMetrics(cdp);
  for (const key of ["TaskDuration", "ScriptDuration", "LayoutDuration"]) {
    if (key in previous) cdpMetrics[key] = Math.max(0, cdpMetrics[key] - previous[key]);
  }
  return { ...samples, longTasks: summary(samples.longTasks), cdp: cdpMetrics };
}

try {
  const results = [];
  for (let run = 0; run < rounds; run += 1) {
    const context = await browser.newContext(options);
    try {
      await context.addInitScript(() => {
        const performanceState = { longTasks: [], lcp: null, cls: 0, peakObservedHeap: 0 };
        window.__profilePerformance = performanceState;
        let shiftSession = { start: 0, end: 0, value: 0 };
        const recordHeap = () => {
          performanceState.peakObservedHeap = Math.max(
            performanceState.peakObservedHeap, performance.memory?.usedJSHeapSize || 0
          );
        };
        for (const type of ["longtask", "largest-contentful-paint", "layout-shift"]) {
          const observer = new PerformanceObserver((records) => {
            for (const entry of records.getEntries()) {
              if (type === "longtask") performanceState.longTasks.push(entry.duration);
              if (type === "largest-contentful-paint") performanceState.lcp = entry.startTime;
              if (type === "layout-shift" && !entry.hadRecentInput) {
                if (entry.startTime - shiftSession.end >= 1000 || entry.startTime - shiftSession.start >= 5000) {
                  shiftSession = { start: entry.startTime, end: entry.startTime, value: 0 };
                }
                shiftSession.end = entry.startTime;
                shiftSession.value += entry.value;
                performanceState.cls = Math.max(performanceState.cls, shiftSession.value);
              }
            }
            recordHeap();
          });
          observer.observe({ type, buffered: true });
        }
        window.addEventListener("load", recordHeap, { once: true });
      });
      const page = await context.newPage();
      const cdp = await context.newCDPSession(page);
      await cdp.send("Performance.enable");
      await page.goto(url);
      await waitForPage(page);
      const cold = await sample(page, cdp);
      const renderer = await stageSnapshot(page);
      if (hasStage) {
        assert.equal(renderer.canvasCount, 1);
        assert.ok(renderer.renderer, "The actual canvas renderer must be identified");
        assert.equal(/swiftshader|llvmpipe|software/i.test(renderer.renderer), mode === "software");
      } else {
        assert.equal(renderer.canvasCount, 0);
        assert.equal(cold.webglAssetRequests, 0);
      }

      const beforeWarm = await pageMetrics(cdp);
      await page.reload();
      await waitForPage(page);
      const warm = await sample(page, cdp, beforeWarm);
      await page.waitForTimeout(600);
      const idleStart = await stageSnapshot(page);
      const idleMetrics = await pageMetrics(cdp);
      await page.waitForTimeout(750);
      const idleEnd = await stageSnapshot(page);
      const idleFrames = (idleEnd.frames ?? 0) - (idleStart.frames ?? 0);
      assert.equal(idleFrames, 0, "The settled scene rendered while idle");
      const idleCpuMs = Math.max(0, ((await pageMetrics(cdp)).TaskDuration - idleMetrics.TaskDuration) * 1000);

      const frameIntervals = hasStage ? await page.evaluate(async () => {
        const track = document.querySelector(".experience-scroll-track");
        const distance = track.offsetHeight - innerHeight;
        scrollTo(0, distance * 0.63);
        const deltas = [];
        let start = 0;
        let last = 0;
        await new Promise((resolve) => {
          const step = (now) => {
            if (!start) start = now;
            if (last) deltas.push(now - last);
            last = now;
            const progress = Math.min(1, (now - start) / 1400);
            scrollTo(0, distance * (0.63 + progress * 0.19));
            if (progress < 1) requestAnimationFrame(step);
            else resolve();
          };
          requestAnimationFrame(step);
        });
        return deltas;
      }) : [];
      if (hasStage) {
        await page.waitForFunction(() => (window.__CTFSHITCLI_STAGE__?.getState().interactiveBlend ?? 0) > 0.98,
          undefined, { timeout: 60000, polling: 150 });
      }
      const terminal = page.locator(hasStage ? "[data-screen-overlay]" : "#workbench");
      const play = terminal.locator("[data-term-action=play]").first();
      await play.waitFor();
      const control = await play.evaluate((el) => {
        el.scrollIntoView({ block: "nearest" });
        el.addEventListener("click", () => {
          const start = performance.now();
          const surface = el.closest("[data-playback-state]");
          const observer = new MutationObserver(() => {
            observer.disconnect();
            requestAnimationFrame((now) => { window.__profileClickToFrame = Math.max(0, now - start); });
          });
          observer.observe(surface, { attributes: true, attributeFilter: ["data-playback-state"] });
        }, { once: true, capture: true });
        const rect = el.getBoundingClientRect();
        return { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 };
      });
      const playStart = Date.now();
      await page.mouse.click(control.x, control.y);
      await terminal.locator("[data-playback-state=completed]").waitFor({ timeout: 60000 });
      const playbackMs = Date.now() - playStart;
      const stageAfterPlayback = await stageSnapshot(page);
      const clickToFrameMs = await page.evaluate(() => window.__profileClickToFrame ?? null);
      results.push({ cold, warm, renderer, idleFrames, idleCpuMs, frameIntervals: summary(frameIntervals),
        intervalsOver25ms: frameIntervals.filter((delta) => delta > 25).length,
        clickToFrameMs, playbackMs, stageAfterPlayback });
    } finally {
      await context.close();
    }
  }
  console.log(JSON.stringify({ url, mode, browser: browser.version(), args, options, results }, null, 2));
} finally {
  await browser.close();
}
