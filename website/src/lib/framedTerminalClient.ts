import { monitorAudio } from "@/lib/monitorAudio";
import type { MonitorPowerState, PlaybackState } from "@/lib/motionConfig";

interface DemoEntry {
  id: string;
  label: string;
  category: string;
  command: string;
  exitCode: number;
  lines: string[];
}

interface WorkbenchCopy {
  badge: string;
  play: string;
  pause: string;
  resume: string;
  replay: string;
  reset: string;
  copy: string;
  copied: string;
  copyFailed: string;
  soundOn: string;
  soundOff: string;
  expand: string;
  collapse: string;
  readyHint: string;
  excerpt: string;
  linesLabel: string;
  exitCodeLabel: string;
  statusIdle: string;
  statusTyping: string;
  statusOutput: string;
  statusPaused: string;
  statusCompleted: string;
  statusOff: string;
  btnPowerOn: string;
  btnPowerOff: string;
  btnPrev: string;
  btnNext: string;
  liveStarted: string;
  livePaused: string;
  liveResumed: string;
  liveReset: string;
  liveCompleted: string;
  liveCopied: string;
  livePowerOn: string;
  livePowerOff: string;
  liveSoundOn: string;
  liveSoundOff: string;
}

interface TerminalPayload {
  locale: "en" | "tr";
  workbench: WorkbenchCopy;
  demos: DemoEntry[];
}

export interface TerminalSyncDetail {
  id: string;
  state: PlaybackState;
  powerState: MonitorPowerState;
  typedChars: number;
  enter: boolean;
  lines: number;
}

const CHAR_DELAY_MS = 22;
const ENTER_DELAY_MS = 200;
const LINE_DELAY_MS = 75;
const COMPLETE_DELAY_MS = 180;
const WAKE_DELAY_MS = 260;
const DEMO_SESSION_KEY = "ctfshitcli-demo-progress";
const EN_LANG_IDS = new Set(["organize", "help", "writeups"]);

function prefersReducedMotion(): boolean {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function appendSyntaxLine(pre: HTMLElement, text: string): void {
  if (!text) {
    pre.appendChild(document.createTextNode(" "));
    return;
  }
  const m = text.match(/^(\s*)"([^"]+)"(\s*:\s*)(.+)$/);
  if (!m) {
    pre.appendChild(document.createTextNode(text));
    return;
  }
  const [, indent, key, sep, rawVal] = m;
  const hasComma = rawVal.endsWith(",");
  const val = hasComma ? rawVal.slice(0, -1) : rawVal;
  const isOk = val.includes('"ok"') || val.includes("PASS");
  const isNum = /^\d+$/.test(val.trim());

  if (indent) pre.appendChild(document.createTextNode(indent));

  const keySpan = document.createElement("span");
  keySpan.className = "text-[#93C5FD]";
  keySpan.textContent = `"${key}"`;
  pre.appendChild(keySpan);

  const sepSpan = document.createElement("span");
  sepSpan.className = "text-[#8E8E98]";
  sepSpan.textContent = sep;
  pre.appendChild(sepSpan);

  const valSpan = document.createElement("span");
  valSpan.className = isOk ? "text-[#34D399]" : isNum ? "text-[#FF8B42]" : "text-[#EAEAEA]";
  valSpan.textContent = val;
  pre.appendChild(valSpan);

  if (hasComma) {
    const commaSpan = document.createElement("span");
    commaSpan.className = "text-[#8E8E98]";
    commaSpan.textContent = ",";
    pre.appendChild(commaSpan);
  }
}

export function initFramedExperience(): void {
  const experienceRoot = document.getElementById("experience-root");
  if (!experienceRoot) return;

  // 1. Immediate stage-mode resolution for mobile / reduced-motion (< 1024px)
  const mqDesktop = window.matchMedia("(min-width: 1024px)");
  const mqReduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  const syncMobileStageMode = () => {
    if (mqReduced.matches) {
      experienceRoot.setAttribute("data-stage-mode", "reduced-motion");
    } else if (!mqDesktop.matches) {
      experienceRoot.setAttribute("data-stage-mode", "mobile-static");
    }
  };
  syncMobileStageMode();
  mqDesktop.addEventListener("change", syncMobileStageMode);
  mqReduced.addEventListener("change", syncMobileStageMode);

  // 2. Hero install copy button
  const heroCopyBtn = experienceRoot.querySelector<HTMLButtonElement>("[data-hero-copy]");
  if (heroCopyBtn) {
    let heroCopyTimer: number | null = null;
    heroCopyBtn.addEventListener("click", async () => {
      const text = heroCopyBtn.dataset.copyText || "";
      const copyIcon = heroCopyBtn.querySelector("[data-hero-copy-icon]");
      const checkIcon = heroCopyBtn.querySelector("[data-hero-check-icon]");
      const label = heroCopyBtn.querySelector("[data-hero-copy-label]");
      const live = experienceRoot.querySelector<HTMLElement>("[data-hero-copy-live]");
      try {
        await navigator.clipboard.writeText(text);
        copyIcon?.classList.add("hidden");
        checkIcon?.classList.remove("hidden");
        if (label) {
          label.textContent = heroCopyBtn.dataset.copiedLabel || "";
          label.classList.add("text-[#34D399]");
        }
        if (live) live.textContent = heroCopyBtn.dataset.copiedStatus || "";
        if (heroCopyTimer !== null) window.clearTimeout(heroCopyTimer);
        heroCopyTimer = window.setTimeout(() => {
          copyIcon?.classList.remove("hidden");
          checkIcon?.classList.add("hidden");
          if (label) {
            label.textContent = heroCopyBtn.dataset.copyLabel || "";
            label.classList.remove("text-[#34D399]");
          }
          if (live) live.textContent = "";
        }, 2000);
      } catch {
        if (label) {
          label.textContent = heroCopyBtn.dataset.copyLabel || "";
          label.classList.remove("text-[#34D399]");
        }
      }
    });
  }

  // 3. Hero "Try the terminal" smooth desktop scroll when WebGL2 is active
  const tryTerminalLink = experienceRoot.querySelector<HTMLAnchorElement>("[data-try-terminal]");
  const trackEl = experienceRoot.querySelector<HTMLElement>(".experience-scroll-track");
  tryTerminalLink?.addEventListener("click", (event) => {
    const mode = experienceRoot.getAttribute("data-stage-mode");
    if (
      mode !== "webgl2" ||
      !trackEl ||
      event.detail === 0 ||
      event.ctrlKey ||
      event.metaKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }
    event.preventDefault();
    if (window.location.hash !== "#workbench") {
      window.history.pushState(null, "", "#workbench");
    }
    const top = trackEl.getBoundingClientRect().top + window.scrollY;
    const distance = trackEl.offsetHeight - window.innerHeight;
    window.scrollTo({ top: top + distance * 0.82, behavior: "smooth" });
  });

  // 4. Mobile architecture toggle
  const mobileArchToggle = experienceRoot.querySelector<HTMLButtonElement>("[data-mobile-arch-toggle]");
  const mobileArchImg = experienceRoot.querySelector<HTMLImageElement>("[data-mobile-arch-img]");
  const mobileArchLabel = experienceRoot.querySelector<HTMLElement>("[data-mobile-arch-label]");
  if (mobileArchToggle && mobileArchImg) {
    let exploded = true;
    mobileArchToggle.addEventListener("click", () => {
      exploded = !exploded;
      const src = exploded ? mobileArchImg.dataset.explodedSrc : mobileArchImg.dataset.heroSrc;
      const srcset = exploded ? mobileArchImg.dataset.explodedSrcset : mobileArchImg.dataset.heroSrcset;
      const alt = exploded ? mobileArchImg.dataset.explodedAlt : mobileArchImg.dataset.heroAlt;
      if (src) mobileArchImg.src = src;
      if (srcset) mobileArchImg.srcset = srcset;
      if (alt) mobileArchImg.alt = alt;
      if (mobileArchLabel) {
        mobileArchLabel.textContent =
          (exploded ? mobileArchToggle.dataset.labelAssembled : mobileArchToggle.dataset.labelExploded) || "";
      }
    });
  }

  // 5. Framed Terminal controller (boot immediately on mobile/reduced-motion; defer on desktop WebGL)
  let terminalBooted = false;
  let applySyncDetail: ((detail: TerminalSyncDetail) => void) | null = null;

  const bootFramedTerminal = () => {
    if (terminalBooted) return;
    terminalBooted = true;
    const root = experienceRoot.querySelector<HTMLElement>("[data-framed-terminal-root]");
    const dataEl = root?.querySelector<HTMLScriptElement>("[data-framed-terminal-data]");
    if (!root || !dataEl?.textContent) return;

    const payload = JSON.parse(dataEl.textContent) as TerminalPayload;
    const { workbench: w, demos } = payload;

  let activeIndex = 0;
  let playbackState: PlaybackState = "idle";
  let powerState: MonitorPowerState = "on";
  let soundEnabled = false;
  let typedChars = 0;
  let enterDone = false;
  let visibleLines = 0;
  let renderedLineCount = 0;
  let renderedDemoId = "";
  let copied = false;
  let copyFailed = false;
  let expandedOpen = false;

  let runId = 0;
  let stepTimer: number | null = null;
  let wakeTimer: number | null = null;
  let copyTimer: number | null = null;

  const dialog = root.querySelector<HTMLDialogElement>("[data-framed-dialog]");
  const dialogMount = root.querySelector<HTMLElement>("[data-dialog-mount]");
  const framedShell = root.firstElementChild as HTMLElement | null;
  const surface = root.querySelector<HTMLElement>("[data-playback-state]");
  const toolbar = root.querySelector<HTMLElement>("[data-term-toolbar]");
  const led = root.querySelector<HTMLElement>("[data-term-led]");
  const bezelLed = root.querySelector<HTMLElement>("[data-bezel-led]");
  const statusBadge = root.querySelector<HTMLElement>("[data-term-status-badge]");
  const primaryBtn = root.querySelector<HTMLButtonElement>('[data-term-action="play"]');
  const iconPlay = primaryBtn?.querySelector("[data-icon-play]");
  const iconPause = primaryBtn?.querySelector("[data-icon-pause]");
  const primaryLabel = primaryBtn?.querySelector("[data-primary-label]");
  const resetBtn = root.querySelector<HTMLButtonElement>('[data-term-action="reset"]');
  const copyBtn = root.querySelector<HTMLButtonElement>('[data-term-action="copy"]');
  const copyIcon = copyBtn?.querySelector("[data-copy-icon]");
  const checkIcon = copyBtn?.querySelector("[data-check-icon]");
  const copyLabelEl = copyBtn?.querySelector("[data-copy-label]");
  const soundBtn = root.querySelector<HTMLButtonElement>('[data-term-action="sound"]');
  const soundOffIcon = soundBtn?.querySelector("[data-sound-off-icon]");
  const soundOnIcon = soundBtn?.querySelector("[data-sound-on-icon]");
  const soundLabelEl = soundBtn?.querySelector("[data-sound-label]");
  const expandBtn = root.querySelector<HTMLButtonElement>('[data-term-action="expand"]');
  const selectEl = root.querySelector<HTMLSelectElement>("[data-term-select]");
  const gridEl = root.querySelector<HTMLElement>("[data-term-grid]");
  const tabBtns = Array.from(root.querySelectorAll<HTMLButtonElement>("[data-term-tab]"));
  const panelEl = root.querySelector<HTMLElement>("[data-term-panel]");
  const cmdEl = root.querySelector<HTMLElement>("[data-term-cmd]");
  const cursorEl = root.querySelector<HTMLElement>("[data-term-cursor]");
  const exitEl = root.querySelector<HTMLElement>("[data-term-exit]");
  const copyFailedEl = root.querySelector<HTMLElement>("[data-term-copy-failed]");
  const idleBox = root.querySelector<HTMLElement>("[data-term-idle-box]");
  const idleMeta = root.querySelector<HTMLElement>("[data-term-idle-meta]");
  const outputBox = root.querySelector<HTMLElement>("[data-term-output-box]");
  const preEl = root.querySelector<HTMLElement>("[data-term-pre]");
  const wakeEl = root.querySelector<HTMLElement>("[data-term-wake]");
  const standbyEl = root.querySelector<HTMLElement>("[data-monitor-standby]");
  const powerRestoreBtn = root.querySelector<HTMLButtonElement>('[data-term-action="power-restore"]');
  const liveEl = root.querySelector<HTMLElement>("[data-term-live]");

  const bezelPower = root.querySelector<HTMLButtonElement>('[data-bezel-button="power"]');
  const bezelPrev = root.querySelector<HTMLButtonElement>('[data-bezel-button="prev"]');
  const bezelNext = root.querySelector<HTMLButtonElement>('[data-bezel-button="next"]');
  const bezelPlayPause = root.querySelector<HTMLButtonElement>('[data-bezel-button="playPause"]');
  const bezelPlayIcon = bezelPlayPause?.querySelector("[data-bezel-play-icon]");
  const bezelPauseIcon = bezelPlayPause?.querySelector("[data-bezel-pause-icon]");

  // Add collapse button inside toolbar for expanded mode (hidden when not expanded)
  let collapseBtn: HTMLButtonElement | null = null;
  if (toolbar) {
    collapseBtn = document.createElement("button");
    collapseBtn.type = "button";
    collapseBtn.setAttribute("data-term-action", "collapse");
    collapseBtn.className =
      "hidden min-h-9 px-3 font-mono text-xs border border-[rgba(234,234,234,0.18)] bg-[#191919] text-[#EAEAEA] hover:border-[#FF5A1F] items-center gap-1.5 rounded-[2px] cursor-pointer transition-colors";
    collapseBtn.innerHTML =
      '<svg class="size-3.5 text-[#FF8B42]" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 14 10 14 10 20"/><polyline points="20 10 14 10 14 4"/><line x1="14" x2="21" y1="10" y2="3"/><line x1="3" x2="10" y1="21" y2="14"/></svg>' +
      `<span>${w.collapse}</span>`;
    toolbar.lastElementChild?.appendChild(collapseBtn);
  }

  const clearStepTimer = () => {
    if (stepTimer !== null) {
      window.clearTimeout(stepTimer);
      stepTimer = null;
    }
  };

  const clearWakeTimer = () => {
    if (wakeTimer !== null) {
      window.clearTimeout(wakeTimer);
      wakeTimer = null;
    }
  };

  const setLive = (msg: string) => {
    if (liveEl) liveEl.textContent = msg;
  };

  const renderProgress = () => {
    const demo = demos[activeIndex];
    const isOff = powerState === "off";
    const isIdle = !isOff && (playbackState === "idle" || playbackState === "reset");
    const isCompleted = !isOff && playbackState === "completed";

    if (cmdEl) {
      cmdEl.textContent = isIdle ? demo.command : demo.command.slice(0, typedChars);
    }
    if (cursorEl) {
      const showCursor =
        !isOff && (isIdle || playbackState === "typing" || playbackState === "paused");
      cursorEl.classList.toggle("hidden", !showCursor);
    }
    if (idleBox) idleBox.classList.toggle("hidden", !isIdle);
    if (outputBox) outputBox.classList.toggle("hidden", isIdle);

    if (isIdle && idleMeta) {
      idleMeta.textContent = `${demo.label} · ${demo.lines.length} ${w.linesLabel} · ${w.exitCodeLabel} ${demo.exitCode}`;
    }

    if (!isIdle && preEl) {
      if (renderedDemoId !== demo.id || visibleLines < renderedLineCount) {
        preEl.textContent = "";
        renderedLineCount = 0;
        renderedDemoId = demo.id;
        if (EN_LANG_IDS.has(demo.id)) {
          preEl.setAttribute("lang", "en");
        } else {
          preEl.removeAttribute("lang");
        }
      }
      const target = Math.min(visibleLines, demo.lines.length);
      for (let i = renderedLineCount; i < target; i++) {
        if (i > 0) preEl.appendChild(document.createTextNode("\n"));
        appendSyntaxLine(preEl, demo.lines[i]);
      }
      renderedLineCount = target;
    } else if (isIdle && preEl && renderedLineCount > 0) {
      preEl.textContent = "";
      renderedLineCount = 0;
      renderedDemoId = demo.id;
    }

    if (exitEl) {
      exitEl.className = `font-mono shrink-0 tabular-nums text-[11px] ${
        isCompleted ? "text-[#34D399]" : "text-[#8E8E98]"
      }`;
    }
  };

  const renderChrome = () => {
    const demo = demos[activeIndex];
    const isOff = powerState === "off";
    const isWaking = powerState === "waking";
    const isRunning = !isOff && (playbackState === "typing" || playbackState === "output");
    const isPaused = !isOff && playbackState === "paused";
    const isCompleted = !isOff && playbackState === "completed";
    const primaryAction = isRunning ? "pause" : isPaused ? "resume" : isCompleted ? "replay" : "play";

    const statusText = isOff
      ? w.statusOff
      : playbackState === "typing"
        ? w.statusTyping
        : playbackState === "output"
          ? w.statusOutput
          : playbackState === "paused"
            ? w.statusPaused
            : playbackState === "completed"
              ? w.statusCompleted
              : w.statusIdle;

    const ledColor = isOff
      ? "bg-[#646873]"
      : playbackState === "typing"
        ? "bg-[#FF5A1F]"
        : playbackState === "output"
          ? "bg-[#FF7832]"
          : playbackState === "paused"
            ? "bg-[#B86B35]"
            : playbackState === "completed"
              ? "bg-[#34D399]"
              : "bg-[#FF8B42]";

    if (surface) {
      surface.dataset.playbackState = playbackState;
      surface.dataset.monitorPower = powerState;
    }
    if (led) {
      led.className = `size-2 inline-block shrink-0 transition-colors ${ledColor}`;
    }
    if (bezelLed) {
      bezelLed.className = `inline-block w-8 h-1.5 rounded-[1px] ${ledColor}`;
    }
    if (statusBadge) {
      statusBadge.textContent = statusText;
      statusBadge.className = `font-mono px-1.5 py-0.5 border rounded-[2px] shrink-0 text-[10px] ${
        isOff
          ? "border-[rgba(234,234,234,0.14)] text-[#8E8E98]"
          : isRunning
            ? "border-[#FF5A1F] text-[#FF8B42] bg-[rgba(255,90,31,0.12)]"
            : isCompleted
              ? "border-[#34D399]/50 text-[#34D399] bg-[rgba(52,211,153,0.08)]"
              : "border-[rgba(234,234,234,0.14)] text-[#8E8E98]"
      }`;
    }
    if (exitEl) {
      exitEl.textContent = isCompleted ? `${w.exitCodeLabel} ${demo.exitCode}` : statusText;
    }

    if (toolbar) toolbar.inert = isOff;
    if (gridEl) {
      gridEl.inert = isOff;
      gridEl.classList.toggle("opacity-15", isOff);
      gridEl.classList.toggle("pointer-events-none", isOff);
      gridEl.classList.toggle("select-none", isOff);
    }
    if (wakeEl) wakeEl.classList.toggle("hidden", !isWaking);
    if (standbyEl) {
      standbyEl.classList.toggle("hidden", !isOff);
      standbyEl.classList.toggle("flex", isOff);
    }

    if (primaryBtn) {
      primaryBtn.dataset.termAction = primaryAction;
      primaryBtn.disabled = isOff;
      primaryBtn.className = `font-mono font-semibold inline-flex items-center gap-1.5 rounded-[2px] cursor-pointer transition-colors disabled:opacity-40 disabled:cursor-not-allowed min-h-9 px-3 text-xs ${
        isRunning || isCompleted
          ? "border border-[#FF5A1F]/60 bg-[#191919] text-[#FF8B42] hover:border-[#FF8B42]"
          : "bg-[#FF5A1F] hover:bg-[#FF8B42] text-[#0C0C0C]"
      }`;
    }
    iconPlay?.classList.toggle("hidden", isRunning);
    iconPause?.classList.toggle("hidden", !isRunning);
    if (primaryLabel) primaryLabel.textContent = w[primaryAction];

    if (resetBtn) resetBtn.disabled = isOff;
    if (copyBtn) {
      copyBtn.disabled = isOff;
      copyBtn.setAttribute("aria-label", copied ? w.copied : w.copy);
    }
    copyIcon?.classList.toggle("hidden", copied);
    checkIcon?.classList.toggle("hidden", !copied);
    if (copyLabelEl) {
      copyLabelEl.textContent = copied ? w.copied : w.copy;
      copyLabelEl.classList.toggle("hidden", !copied);
      copyLabelEl.classList.toggle("sm:inline", !copied);
      copyLabelEl.classList.toggle("text-[#34D399]", copied);
    }
    if (copyFailedEl) {
      copyFailedEl.classList.toggle("hidden", !copyFailed);
    }

    if (soundBtn) {
      soundBtn.setAttribute("aria-pressed", String(soundEnabled));
      soundBtn.setAttribute("aria-label", soundEnabled ? w.soundOn : w.soundOff);
      soundBtn.className = `font-mono border inline-flex items-center gap-1 rounded-[2px] cursor-pointer transition-colors min-h-9 px-2.5 text-xs ${
        soundEnabled
          ? "border-[rgba(255,90,31,0.5)] bg-[rgba(255,90,31,0.12)] text-[#FF8B42]"
          : "border-[rgba(234,234,234,0.14)] bg-[#191919] text-[#A1A1AA] hover:text-[#EAEAEA]"
      }`;
    }
    soundOffIcon?.classList.toggle("hidden", soundEnabled);
    soundOnIcon?.classList.toggle("hidden", !soundEnabled);
    if (soundLabelEl) soundLabelEl.textContent = soundEnabled ? w.soundOn : w.soundOff;

    if (expandBtn) {
      expandBtn.disabled = isOff;
      expandBtn.classList.toggle("hidden", expandedOpen);
      expandBtn.classList.toggle("inline-flex", !expandedOpen);
    }
    if (collapseBtn) {
      collapseBtn.classList.toggle("hidden", !expandedOpen);
      collapseBtn.classList.toggle("inline-flex", expandedOpen);
    }

    if (selectEl) {
      selectEl.value = String(activeIndex);
      selectEl.disabled = isOff;
    }

    tabBtns.forEach((btn, idx) => {
      const selected = idx === activeIndex;
      btn.disabled = isOff;
      btn.setAttribute("aria-selected", String(selected));
      btn.tabIndex = selected && !isOff ? 0 : -1;
      btn.className = `text-left transition-colors cursor-pointer shrink-0 px-4 py-3 ${
        selected
          ? "bg-[rgba(255,90,31,0.14)] text-[#EAEAEA] border-l-2 border-l-[#FF5A1F]"
          : "text-[#A1A1AA] hover:bg-[#191919] hover:text-[#EAEAEA]"
      }`;
    });

    if (panelEl) {
      panelEl.setAttribute("aria-labelledby", `${tabBtns[activeIndex]?.id || ""}`);
      panelEl.tabIndex = isOff ? -1 : 0;
    }

    if (bezelPower) {
      bezelPower.setAttribute("aria-label", isOff ? w.btnPowerOn : w.btnPowerOff);
      bezelPower.setAttribute("aria-pressed", String(!isOff));
      bezelPower.className = `min-h-11 min-w-11 px-2.5 border rounded-[2px] inline-flex items-center justify-center cursor-pointer transition-colors ${
        isOff
          ? "border-[#FF5A1F] bg-[rgba(255,90,31,0.16)] text-[#FF8B42]"
          : "border-[rgba(234,234,234,0.16)] bg-[#191919] text-[#EAEAEA]"
      }`;
    }
    if (bezelPrev) bezelPrev.disabled = isOff;
    if (bezelNext) bezelNext.disabled = isOff;
    if (bezelPlayPause) {
      bezelPlayPause.disabled = isOff;
      bezelPlayPause.setAttribute("aria-label", w[primaryAction]);
      bezelPlayPause.className = `min-h-11 min-w-11 px-2.5 border rounded-[2px] inline-flex items-center justify-center cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${
        isRunning
          ? "border-[#FF5A1F] bg-[rgba(255,90,31,0.16)] text-[#FF8B42]"
          : "border-[rgba(234,234,234,0.16)] bg-[#191919] text-[#EAEAEA]"
      }`;
    }
    bezelPlayIcon?.classList.toggle("hidden", isRunning);
    bezelPauseIcon?.classList.toggle("hidden", !isRunning);

    renderProgress();
  };

  const scheduleStep = (activeRun: number, idx: number, phase: "typing" | "enter" | "output") => {
    if (activeRun !== runId || powerState === "off") return;
    const demo = demos[idx];

    if (phase === "typing") {
      if (typedChars < demo.command.length) {
        stepTimer = window.setTimeout(() => {
          if (activeRun !== runId || powerState === "off") return;
          typedChars += 1;
          renderProgress();
          monitorAudio.playKeyTick();
          scheduleStep(activeRun, idx, "typing");
        }, CHAR_DELAY_MS);
        return;
      }
      stepTimer = window.setTimeout(() => {
        if (activeRun !== runId || powerState === "off") return;
        enterDone = true;
        playbackState = "output";
        renderChrome();
        scheduleStep(activeRun, idx, "output");
      }, ENTER_DELAY_MS);
      return;
    }

    if (phase === "enter") {
      stepTimer = window.setTimeout(() => {
        if (activeRun !== runId || powerState === "off") return;
        enterDone = true;
        playbackState = "output";
        renderChrome();
        scheduleStep(activeRun, idx, "output");
      }, ENTER_DELAY_MS);
      return;
    }

    if (visibleLines < demo.lines.length) {
      stepTimer = window.setTimeout(() => {
        if (activeRun !== runId || powerState === "off") return;
        visibleLines += 1;
        renderProgress();
        scheduleStep(activeRun, idx, "output");
      }, LINE_DELAY_MS);
      return;
    }

    stepTimer = window.setTimeout(() => {
      if (activeRun !== runId || powerState === "off") return;
      playbackState = "completed";
      renderChrome();
      monitorAudio.playComplete();
      setLive(w.liveCompleted.replace("{exitCode}", String(demo.exitCode)));
    }, COMPLETE_DELAY_MS);
  };

  const startFromScratch = (idx: number) => {
    if (powerState === "off") return;
    runId += 1;
    const currentRun = runId;
    clearStepTimer();
    activeIndex = idx;
    const demo = demos[idx];

    if (prefersReducedMotion()) {
      typedChars = demo.command.length;
      enterDone = true;
      visibleLines = demo.lines.length;
      playbackState = "completed";
      renderChrome();
      monitorAudio.playComplete();
      setLive(w.liveCompleted.replace("{exitCode}", String(demo.exitCode)));
      return;
    }

    typedChars = 0;
    enterDone = false;
    visibleLines = 0;
    playbackState = "typing";
    renderChrome();
    setLive(w.liveStarted.replace("{command}", demo.command));
    scheduleStep(currentRun, idx, "typing");
  };

  const pause = () => {
    if (playbackState !== "typing" && playbackState !== "output") return;
    runId += 1;
    clearStepTimer();
    playbackState = "paused";
    renderChrome();
    monitorAudio.playButtonClick();
    setLive(w.livePaused);
  };

  const resume = () => {
    if (powerState === "off" || playbackState !== "paused") return;
    if (prefersReducedMotion()) {
      startFromScratch(activeIndex);
      return;
    }
    runId += 1;
    const currentRun = runId;
    clearStepTimer();
    monitorAudio.playButtonClick();
    const demo = demos[activeIndex];
    setLive(w.liveResumed);

    if (typedChars < demo.command.length) {
      playbackState = "typing";
      renderChrome();
      scheduleStep(currentRun, activeIndex, "typing");
    } else if (!enterDone) {
      playbackState = "typing";
      renderChrome();
      scheduleStep(currentRun, activeIndex, "enter");
    } else {
      playbackState = "output";
      renderChrome();
      scheduleStep(currentRun, activeIndex, "output");
    }
  };

  const togglePlayPause = () => {
    if (powerState === "off") return;
    if (playbackState === "typing" || playbackState === "output") {
      pause();
    } else if (playbackState === "paused") {
      resume();
    } else {
      monitorAudio.playButtonClick();
      startFromScratch(activeIndex);
    }
  };

  const reset = () => {
    if (powerState === "off") return;
    runId += 1;
    clearStepTimer();
    typedChars = 0;
    enterDone = false;
    visibleLines = 0;
    playbackState = "reset";
    renderChrome();
    monitorAudio.playButtonClick();
    setLive(w.liveReset);
  };

  const selectCategory = (idx: number) => {
    if (powerState === "off") return;
    runId += 1;
    clearStepTimer();
    copied = false;
    copyFailed = false;
    activeIndex = ((idx % demos.length) + demos.length) % demos.length;
    typedChars = 0;
    enterDone = false;
    visibleLines = 0;
    playbackState = "idle";
    renderChrome();
    monitorAudio.playButtonClick();
    const target = demos[activeIndex];
    setLive(`${target.label}: ${target.command}`);
  };

  const togglePower = () => {
    clearWakeTimer();
    if (powerState === "on" || powerState === "waking") {
      if (playbackState === "typing" || playbackState === "output") {
        runId += 1;
        clearStepTimer();
        playbackState = "paused";
      }
      powerState = "off";
      renderChrome();
      monitorAudio.playPowerOff();
      setLive(w.livePowerOff);
      return;
    }

    monitorAudio.playPowerOn();
    if (prefersReducedMotion()) {
      powerState = "on";
      renderChrome();
      setLive(w.livePowerOn);
      return;
    }
    powerState = "waking";
    renderChrome();
    setLive(w.livePowerOn);
    wakeTimer = window.setTimeout(() => {
      powerState = "on";
      wakeTimer = null;
      renderChrome();
    }, WAKE_DELAY_MS);
  };

  const toggleSound = () => {
    soundEnabled = !soundEnabled;
    monitorAudio.setEnabled(soundEnabled);
    if (soundEnabled) monitorAudio.playButtonClick();
    renderChrome();
    setLive(soundEnabled ? w.liveSoundOn : w.liveSoundOff);
  };

  const copyCommand = async () => {
    if (powerState === "off") return;
    const copiedIdx = activeIndex;
    const cmd = demos[copiedIdx].command;
    copyFailed = false;
    try {
      await navigator.clipboard.writeText(cmd);
      if (activeIndex !== copiedIdx) return;
      copied = true;
      renderChrome();
      monitorAudio.playButtonClick();
      setLive(w.liveCopied);
      if (copyTimer !== null) window.clearTimeout(copyTimer);
      copyTimer = window.setTimeout(() => {
        copied = false;
        renderChrome();
      }, 2000);
    } catch {
      if (activeIndex === copiedIdx) {
        copied = false;
        copyFailed = true;
        renderChrome();
        setLive(w.liveCopied ? w.copyFailed : "");
      }
    }
  };

  const openExpanded = () => {
    if (!dialog || !dialogMount || !surface || expandedOpen) return;
    expandedOpen = true;
    dialogMount.appendChild(surface);
    surface.classList.add("h-full");
    renderChrome();
    dialog.showModal();
    collapseBtn?.focus();
  };

  const closeExpanded = () => {
    if (!dialog || !framedShell || !surface || !expandedOpen) return;
    expandedOpen = false;
    if (dialog.open) dialog.close();
    const bezelFooter = framedShell.lastElementChild;
    if (bezelFooter) {
      framedShell.insertBefore(surface, bezelFooter);
    }
    surface.classList.remove("h-full");
    renderChrome();
    expandBtn?.focus({ preventScroll: true });
  };

  // Restore session progress if navigated to #workbench
  try {
    const raw = sessionStorage.getItem(DEMO_SESSION_KEY);
    if (raw && window.location.hash === "#workbench") {
      const saved = JSON.parse(raw) as { id?: string; state?: string; typedFraction?: number; enter?: boolean; lines?: number };
      const idx = demos.findIndex((d) => d.id === saved.id);
      if (idx >= 0) {
        const demo = demos[idx];
        const restoredState: PlaybackState =
          saved.state === "completed"
            ? "completed"
            : ["typing", "output", "paused"].includes(saved.state || "")
              ? "paused"
              : "idle";
        activeIndex = idx;
        if (restoredState !== "idle") {
          enterDone = restoredState === "completed" || saved.enter === true;
          const fraction = Math.min(1, Math.max(0, Number(saved.typedFraction) || 0));
          typedChars = enterDone ? demo.command.length : Math.round(fraction * demo.command.length);
          visibleLines =
            restoredState === "completed"
              ? demo.lines.length
              : Math.min(demo.lines.length, Math.max(0, Math.floor(Number(saved.lines) || 0)));
          playbackState = restoredState;
        }
      }
    }
  } catch {
    // Storage may be disabled in private browsing.
  }

  renderChrome();

  // Event listeners
  primaryBtn?.addEventListener("click", togglePlayPause);
  resetBtn?.addEventListener("click", reset);
  copyBtn?.addEventListener("click", copyCommand);
  soundBtn?.addEventListener("click", toggleSound);
  expandBtn?.addEventListener("click", openExpanded);
  collapseBtn?.addEventListener("click", closeExpanded);
  powerRestoreBtn?.addEventListener("click", togglePower);
  bezelPower?.addEventListener("click", togglePower);
  bezelPrev?.addEventListener("click", () => selectCategory(activeIndex - 1));
  bezelNext?.addEventListener("click", () => selectCategory(activeIndex + 1));
  bezelPlayPause?.addEventListener("click", togglePlayPause);

  selectEl?.addEventListener("change", () => {
    selectCategory(Number(selectEl.value));
  });

  tabBtns.forEach((btn, idx) => {
    btn.addEventListener("click", () => selectCategory(idx));
    btn.addEventListener("keydown", (e) => {
      if (powerState === "off") return;
      let next = idx;
      if (e.key === "ArrowDown" || e.key === "ArrowRight") {
        e.preventDefault();
        next = (idx + 1) % demos.length;
      } else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
        e.preventDefault();
        next = (idx - 1 + demos.length) % demos.length;
      } else if (e.key === "Home") {
        e.preventDefault();
        next = 0;
      } else if (e.key === "End") {
        e.preventDefault();
        next = demos.length - 1;
      } else {
        return;
      }
      selectCategory(next);
      tabBtns[next]?.focus();
    });
  });

  dialog?.addEventListener("cancel", (e) => {
    e.preventDefault();
    closeExpanded();
  });

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      if (playbackState === "typing" || playbackState === "output") {
        runId += 1;
        clearStepTimer();
        playbackState = "paused";
        renderChrome();
        setLive(w.livePaused);
      }
    }
  });

  window.addEventListener("pagehide", () => {
    const mode = experienceRoot.getAttribute("data-stage-mode");
    if (mode === "webgl2") return; // Desktop WebGL ExperienceShell saves its own state
    const demo = demos[activeIndex];
    try {
      sessionStorage.setItem(
        DEMO_SESSION_KEY,
        JSON.stringify({
          id: demo.id,
          state: playbackState,
          typedFraction: typedChars / demo.command.length,
          enter: enterDone,
          lines: visibleLines,
        })
      );
    } catch {
      // ignore
    }
  });

    applySyncDetail = (detail: TerminalSyncDetail) => {
      const idx = demos.findIndex((d) => d.id === detail.id);
      if (idx < 0) return;
      runId += 1;
      clearStepTimer();
      clearWakeTimer();
      activeIndex = idx;
      powerState = detail.powerState;
      playbackState = detail.state === "typing" || detail.state === "output" ? "paused" : detail.state;
      typedChars = detail.typedChars;
      enterDone = detail.enter;
      visibleLines = detail.lines;
      renderChrome();
    };
  };

  if (!mqDesktop.matches || mqReduced.matches) {
    bootFramedTerminal();
  } else {
    const maybeBootForMode = () => {
      const mode = experienceRoot.getAttribute("data-stage-mode");
      if (!mqDesktop.matches || mqReduced.matches || (mode && mode !== "pending" && mode !== "webgl2")) {
        bootFramedTerminal();
        modeObserver.disconnect();
      }
    };
    const modeObserver = new MutationObserver(maybeBootForMode);
    modeObserver.observe(experienceRoot, { attributes: true, attributeFilter: ["data-stage-mode"] });
    mqDesktop.addEventListener("change", maybeBootForMode);
    mqReduced.addEventListener("change", maybeBootForMode);
  }

  // Sync from desktop ExperienceShell on context loss / fallback
  window.addEventListener("ctfshitcli:sync-terminal-to-framed", ((e: CustomEvent<TerminalSyncDetail>) => {
    const detail = e.detail;
    if (!detail) return;
    bootFramedTerminal();
    applySyncDetail?.(detail);
  }) as EventListener);
}
