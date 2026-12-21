import * as React from "react";
import { COPY, type Locale } from "@/data/i18n";
import { TERMINAL_DEMOS, type TerminalDemoEntry } from "@/data/terminalDemos";
import { monitorAudio } from "@/lib/monitorAudio";
import {
  notifySceneUpdate,
  sceneState,
  type MonitorPowerState,
  type PlaybackState,
} from "@/lib/motionConfig";

export interface TerminalPlaybackController {
  activeIndex: number;
  activeDemo: TerminalDemoEntry;
  playbackState: PlaybackState;
  powerState: MonitorPowerState;
  soundEnabled: boolean;
  progress: ReturnType<typeof createPlaybackProgress>;
  copied: boolean;
  copyFailed: boolean;
  liveStatus: string;
  play: () => void;
  pause: () => void;
  resume: () => void;
  replay: () => void;
  reset: () => void;
  togglePlayPause: () => void;
  togglePower: () => void;
  toggleSound: () => void;
  prevCategory: () => void;
  nextCategory: () => void;
  selectCategory: (idx: number) => void;
  copyCommand: () => Promise<void>;
  pauseIfRunning: () => void;
}

const EMPTY_PROGRESS = { typedChars: 0, visibleLines: 0 };

function createPlaybackProgress() {
  let snapshot = EMPTY_PROGRESS;
  const listeners = new Set<() => void>();

  return {
    getSnapshot: () => snapshot,
    getServerSnapshot: () => EMPTY_PROGRESS,
    subscribe(listener: () => void) {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    publish(typedChars: number, visibleLines: number) {
      if (snapshot.typedChars === typedChars && snapshot.visibleLines === visibleLines) return;
      snapshot = { typedChars, visibleLines };
      listeners.forEach((listener) => listener());
    },
  };
}

const CHAR_DELAY_MS = 22;
const DEMO_SESSION_KEY = "ctfshitcli-demo-progress";
const ENTER_DELAY_MS = 200;
const LINE_DELAY_MS = 75;
const COMPLETE_DELAY_MS = 180;
const WAKE_DELAY_MS = 260;

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined") return false;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function useTerminalPlayback(locale: Locale): TerminalPlaybackController {
  const t = COPY[locale];
  const demos = TERMINAL_DEMOS[locale];
  const [activeIndex, setActiveIndex] = React.useState(0);
  const [playbackState, setPlaybackState] = React.useState<PlaybackState>("idle");
  const [powerState, setPowerState] = React.useState<MonitorPowerState>("on");
  const [soundEnabled, setSoundEnabled] = React.useState(false);
  const [progress] = React.useState(createPlaybackProgress);
  const [copied, setCopied] = React.useState(false);
  const [copyFailed, setCopyFailed] = React.useState(false);
  const [liveStatus, setLiveStatus] = React.useState("");

  const timerRef = React.useRef<number | null>(null);
  const wakeTimerRef = React.useRef<number | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);
  const runIdRef = React.useRef(0);

  const stateRef = React.useRef<PlaybackState>("idle");
  const powerRef = React.useRef<MonitorPowerState>("on");
  const indexRef = React.useRef(0);
  const typedRef = React.useRef(0);
  const enterRef = React.useRef(false);
  const linesRef = React.useRef(0);

  const activeDemo = demos[activeIndex];

  const clearTimer = React.useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const clearWakeTimer = React.useCallback(() => {
    if (wakeTimerRef.current !== null) {
      window.clearTimeout(wakeTimerRef.current);
      wakeTimerRef.current = null;
    }
  }, []);

  const syncScenePlayback = React.useCallback((next: PlaybackState) => {
    stateRef.current = next;
    setPlaybackState(next);
    if (sceneState.playbackState !== next) {
      sceneState.playbackState = next;
      notifySceneUpdate();
    }
  }, []);

  const syncPower = React.useCallback((next: MonitorPowerState) => {
    powerRef.current = next;
    setPowerState(next);
    if (sceneState.monitorPower !== next) {
      sceneState.monitorPower = next;
      notifySceneUpdate();
    }
  }, []);

  const mountedRef = React.useRef(true);
  const soundRef = React.useRef(soundEnabled);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      runIdRef.current += 1;
      clearTimer();
      clearWakeTimer();
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      monitorAudio.setEnabled(false);
      sceneState.playbackState = "idle";
      sceneState.monitorPower = "on";
    };
  }, [clearTimer, clearWakeTimer]);

  React.useEffect(() => {
    try {
      const raw = sessionStorage.getItem(DEMO_SESSION_KEY);
      if (raw && window.location.hash === "#workbench") {
        const saved = JSON.parse(raw);
        const index = demos.findIndex((demo) => demo.id === saved.id);
        if (index >= 0) {
          const demo = demos[index];
          const restoredState = saved.state === "completed" ? "completed" :
            ["typing", "output", "paused"].includes(saved.state) ? "paused" : "idle";
          indexRef.current = index;
          setActiveIndex(index);
          if (restoredState !== "idle") {
            enterRef.current = restoredState === "completed" || saved.enter === true;
            const fraction = Math.min(1, Math.max(0, Number(saved.typedFraction) || 0));
            typedRef.current = enterRef.current ? demo.command.length : Math.round(fraction * demo.command.length);
            linesRef.current = restoredState === "completed" ? demo.lines.length :
              Math.min(demo.lines.length, Math.max(0, Math.floor(Number(saved.lines) || 0)));
            progress.publish(typedRef.current, linesRef.current);
            syncScenePlayback(restoredState);
          }
        }
      }
    } catch {
      // Storage can be disabled in private browsing.
    }

    const saveProgress = () => {
      const demo = demos[indexRef.current];
      try {
        sessionStorage.setItem(DEMO_SESSION_KEY, JSON.stringify({
          id: demo.id,
          state: stateRef.current,
          typedFraction: typedRef.current / demo.command.length,
          enter: enterRef.current,
          lines: linesRef.current,
        }));
      } catch {
        // Playback remains available without storage.
      }
    };
    window.addEventListener("pagehide", saveProgress);
    return () => window.removeEventListener("pagehide", saveProgress);
  }, [demos, progress, syncScenePlayback]);

  const scheduleStep = React.useCallback(
    (runId: number, idx: number, fromPhase: "typing" | "enter" | "output") => {
      if (runId !== runIdRef.current || powerRef.current === "off") return;
      const demo = demos[idx];
      const cmdLen = demo.command.length;
      const totalLines = demo.lines.length;

      if (fromPhase === "typing") {
        if (typedRef.current < cmdLen) {
          timerRef.current = window.setTimeout(() => {
            if (runId !== runIdRef.current || powerRef.current === "off") return;
            typedRef.current += 1;
            progress.publish(typedRef.current, linesRef.current);
            monitorAudio.playKeyTick();
            scheduleStep(runId, idx, "typing");
          }, CHAR_DELAY_MS);
          return;
        }
        timerRef.current = window.setTimeout(() => {
          if (runId !== runIdRef.current || powerRef.current === "off") return;
          enterRef.current = true;
          syncScenePlayback("output");
          scheduleStep(runId, idx, "output");
        }, ENTER_DELAY_MS);
        return;
      }

      if (fromPhase === "enter") {
        timerRef.current = window.setTimeout(() => {
          if (runId !== runIdRef.current || powerRef.current === "off") return;
          enterRef.current = true;
          syncScenePlayback("output");
          scheduleStep(runId, idx, "output");
        }, ENTER_DELAY_MS);
        return;
      }

      if (fromPhase === "output") {
        if (linesRef.current < totalLines) {
          timerRef.current = window.setTimeout(() => {
            if (runId !== runIdRef.current || powerRef.current === "off") return;
            linesRef.current += 1;
            progress.publish(typedRef.current, linesRef.current);
            scheduleStep(runId, idx, "output");
          }, LINE_DELAY_MS);
          return;
        }
        timerRef.current = window.setTimeout(() => {
          if (runId !== runIdRef.current || powerRef.current === "off") return;
          syncScenePlayback("completed");
          monitorAudio.playComplete();
          setLiveStatus(
            COPY[locale].workbench.liveCompleted.replace(
              "{exitCode}",
              String(demo.exitCode)
            )
          );
        }, COMPLETE_DELAY_MS);
      }
    },
    [demos, locale, progress, syncScenePlayback]
  );

  const startFromScratch = React.useCallback(
    (idx: number) => {
      if (powerRef.current === "off") return;
      runIdRef.current += 1;
      const runId = runIdRef.current;
      clearTimer();

      const demo = demos[idx];
      indexRef.current = idx;
      setActiveIndex(idx);

      if (prefersReducedMotion()) {
        typedRef.current = demo.command.length;
        enterRef.current = true;
        linesRef.current = demo.lines.length;
        progress.publish(typedRef.current, linesRef.current);
        syncScenePlayback("completed");
        monitorAudio.playComplete();
        setLiveStatus(
          COPY[locale].workbench.liveCompleted.replace(
            "{exitCode}",
            String(demo.exitCode)
          )
        );
        return;
      }

      typedRef.current = 0;
      enterRef.current = false;
      linesRef.current = 0;
      progress.publish(typedRef.current, linesRef.current);
      syncScenePlayback("typing");
      setLiveStatus(
        COPY[locale].workbench.liveStarted.replace("{command}", demo.command)
      );
      scheduleStep(runId, idx, "typing");
    },
    [clearTimer, demos, locale, progress, scheduleStep, syncScenePlayback]
  );

  const play = React.useCallback(() => {
    monitorAudio.playButtonClick();
    startFromScratch(indexRef.current);
  }, [startFromScratch]);

  const replay = React.useCallback(() => {
    monitorAudio.playButtonClick();
    startFromScratch(indexRef.current);
  }, [startFromScratch]);

  const pause = React.useCallback(() => {
    if (stateRef.current !== "typing" && stateRef.current !== "output") return;
    runIdRef.current += 1;
    clearTimer();
    syncScenePlayback("paused");
    monitorAudio.playButtonClick();
    setLiveStatus(t.workbench.livePaused);
  }, [clearTimer, syncScenePlayback, t.workbench.livePaused]);

  const resume = React.useCallback(() => {
    if (powerRef.current === "off" || stateRef.current !== "paused") return;
    if (prefersReducedMotion()) {
      startFromScratch(indexRef.current);
      return;
    }
    runIdRef.current += 1;
    const runId = runIdRef.current;
    clearTimer();
    monitorAudio.playButtonClick();

    const demo = demos[indexRef.current];
    setLiveStatus(t.workbench.liveResumed);

    if (typedRef.current < demo.command.length) {
      syncScenePlayback("typing");
      scheduleStep(runId, indexRef.current, "typing");
    } else if (!enterRef.current) {
      syncScenePlayback("typing");
      scheduleStep(runId, indexRef.current, "enter");
    } else {
      syncScenePlayback("output");
      scheduleStep(runId, indexRef.current, "output");
    }
  }, [clearTimer, demos, scheduleStep, startFromScratch, syncScenePlayback, t.workbench.liveResumed]);

  const togglePlayPause = React.useCallback(() => {
    if (powerRef.current === "off") return;
    const s = stateRef.current;
    if (s === "typing" || s === "output") {
      pause();
    } else if (s === "paused") {
      resume();
    } else {
      play();
    }
  }, [pause, resume, play]);

  const reset = React.useCallback(() => {
    if (powerRef.current === "off") return;
    runIdRef.current += 1;
    clearTimer();
    typedRef.current = 0;
    enterRef.current = false;
    linesRef.current = 0;
    progress.publish(typedRef.current, linesRef.current);
    syncScenePlayback("reset");
    monitorAudio.playButtonClick();
    setLiveStatus(t.workbench.liveReset);
  }, [clearTimer, progress, syncScenePlayback, t.workbench.liveReset]);

  const selectCategory = React.useCallback(
    (idx: number) => {
      if (powerRef.current === "off") return;
      runIdRef.current += 1;
      clearTimer();
      setCopied(false);
      setCopyFailed(false);
      const safeIdx = ((idx % demos.length) + demos.length) % demos.length;
      indexRef.current = safeIdx;
      setActiveIndex(safeIdx);
      typedRef.current = 0;
      enterRef.current = false;
      linesRef.current = 0;
      progress.publish(typedRef.current, linesRef.current);
      syncScenePlayback("idle");
      monitorAudio.playButtonClick();
      const target = demos[safeIdx];
      setLiveStatus(`${target.label[locale]}: ${target.command}`);
    },
    [clearTimer, demos, locale, progress, syncScenePlayback]
  );

  const prevCategory = React.useCallback(() => {
    selectCategory(indexRef.current - 1);
  }, [selectCategory]);

  const nextCategory = React.useCallback(() => {
    selectCategory(indexRef.current + 1);
  }, [selectCategory]);

  const togglePower = React.useCallback(() => {
    clearWakeTimer();
    if (powerRef.current === "on" || powerRef.current === "waking") {
      if (stateRef.current === "typing" || stateRef.current === "output") {
        runIdRef.current += 1;
        clearTimer();
        syncScenePlayback("paused");
      }
      syncPower("off");
      monitorAudio.playPowerOff();
      setLiveStatus(t.workbench.livePowerOff);
      return;
    }

    monitorAudio.playPowerOn();
    if (prefersReducedMotion()) {
      syncPower("on");
      setLiveStatus(t.workbench.livePowerOn);
      return;
    }
    syncPower("waking");
    setLiveStatus(t.workbench.livePowerOn);
    wakeTimerRef.current = window.setTimeout(() => {
      syncPower("on");
      wakeTimerRef.current = null;
    }, WAKE_DELAY_MS);
  }, [
    clearTimer,
    clearWakeTimer,
    syncPower,
    syncScenePlayback,
    t.workbench.livePowerOff,
    t.workbench.livePowerOn,
  ]);

  const toggleSound = React.useCallback(() => {
    const next = !soundRef.current;
    soundRef.current = next;
    setSoundEnabled(next);
    monitorAudio.setEnabled(next);
    if (next) {
      monitorAudio.playButtonClick();
    }
    setLiveStatus(next ? t.workbench.liveSoundOn : t.workbench.liveSoundOff);
  }, [t.workbench.liveSoundOff, t.workbench.liveSoundOn]);

  const copyCommand = React.useCallback(async () => {
    if (powerRef.current === "off") return;
    const copiedIndex = indexRef.current;
    const cmd = demos[copiedIndex].command;
    setCopyFailed(false);
    try {
      await navigator.clipboard.writeText(cmd);
      if (!mountedRef.current || indexRef.current !== copiedIndex) return;
      setCopied(true);
      monitorAudio.playButtonClick();
      setLiveStatus(t.workbench.liveCopied);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) setCopied(false);
      }, 2000);
    } catch {
      if (mountedRef.current && indexRef.current === copiedIndex) {
        setCopied(false);
        setCopyFailed(true);
        setLiveStatus(t.workbench.copyFailed);
      }
    }
  }, [demos, t.workbench.copyFailed, t.workbench.liveCopied]);

  const pauseIfRunning = React.useCallback(() => {
    if (stateRef.current === "typing" || stateRef.current === "output") {
      runIdRef.current += 1;
      clearTimer();
      syncScenePlayback("paused");
      setLiveStatus(t.workbench.livePaused);
    }
  }, [clearTimer, syncScenePlayback, t.workbench.livePaused]);

  React.useEffect(() => {
    const pauseInBackground = () => {
      if (document.hidden) pauseIfRunning();
    };
    document.addEventListener("visibilitychange", pauseInBackground);
    return () => document.removeEventListener("visibilitychange", pauseInBackground);
  }, [pauseIfRunning]);

  return {
    activeIndex,
    activeDemo,
    playbackState,
    powerState,
    soundEnabled,
    progress,
    copied,
    copyFailed,
    liveStatus,
    play,
    pause,
    resume,
    replay,
    reset,
    togglePlayPause,
    togglePower,
    toggleSound,
    prevCategory,
    nextCategory,
    selectCategory,
    copyCommand,
    pauseIfRunning,
  };
}
