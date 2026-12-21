import * as React from "react";
import { ObsidianStage, type PhysicalButtonConfig } from "../three/ObsidianStage";
import { COPY, type Locale } from "@/data/i18n";
import { ARCHITECTURE_LAYERS } from "@/data/architectureLayers";
import { notifySceneUpdate, sceneState, type WebglMode } from "@/lib/motionConfig";
import { useTerminalPlayback } from "@/lib/useTerminalPlayback";
import {
  ExpandedTerminalDialog,
  InteractiveTerminal,
} from "../terminal/InteractiveTerminal";

const DesktopMotion = React.lazy(() => import("./DesktopMotion"));

interface ExperienceShellProps {
  locale: Locale;
}

export function ExperienceShell({ locale }: ExperienceShellProps) {
  const t = COPY[locale];
  const containerRef = React.useRef<HTMLDivElement>(null);
  const trackRef = React.useRef<HTMLDivElement>(null);

  const [manualExploded, setManualExploded] = React.useState<boolean | null>(null);
  const [stageMode, setStageMode] = React.useState<WebglMode>("pending");
  const [expandedOpen, setExpandedOpen] = React.useState<boolean>(false);
  const isDialogOpen = React.useRef(false);
  const desktopExpandBtnRef = React.useRef<HTMLButtonElement>(null);
  const workbenchOpenRef = React.useRef<HTMLButtonElement>(null);
  const playback = useTerminalPlayback(locale);

  React.useEffect(() => {
    const root = document.getElementById("experience-root");
    containerRef.current = root as HTMLDivElement | null;
    trackRef.current = root?.querySelector<HTMLDivElement>(".experience-scroll-track") ?? null;
    workbenchOpenRef.current = root?.querySelector<HTMLButtonElement>("[data-desktop-open-terminal]") ?? null;
  }, []);

  React.useEffect(() => {
    const root = document.getElementById("experience-root");
    if (root && stageMode !== "pending") {
      root.setAttribute("data-stage-mode", stageMode);
    }
    if (stageMode !== "webgl2" && stageMode !== "pending") {
      const snap = playback.progress.getSnapshot();
      window.dispatchEvent(
        new CustomEvent("ctfshitcli:sync-terminal-to-framed", {
          detail: {
            id: playback.activeDemo.id,
            state: playback.playbackState,
            powerState: playback.powerState,
            typedChars: snap.typedChars,
            enter:
              playback.playbackState === "completed" ||
              playback.playbackState === "output" ||
              snap.visibleLines > 0,
            lines: snap.visibleLines,
          },
        })
      );
    }
  }, [stageMode, playback.activeDemo.id, playback.activeDemo.command.length, playback.playbackState, playback.powerState, playback.progress]);

  const openExpanded = React.useCallback(() => {
    isDialogOpen.current = true;
    setExpandedOpen(true);
  }, []);

  const closeExpanded = React.useCallback(() => {
    isDialogOpen.current = false;
    setExpandedOpen(false);
  }, []);

  const resetExplode = React.useCallback(() => {
    setManualExploded(null);
    const explodeText = document.querySelector<HTMLElement>("[data-arch-explode-label]");
    if (explodeText) explodeText.textContent = t.architecture.toggleAssembled;
  }, [t.architecture.toggleAssembled]);

  React.useEffect(() => {
    if (stageMode === "reduced-motion") {
      sceneState.activation = 1;
      sceneState.scrollProgress = 0;
      notifySceneUpdate();
    }
  }, [stageMode]);

  // Wire Scene 05 architecture controls and #workbench desktop open-terminal button
  React.useEffect(() => {
    const root = document.getElementById("experience-root");
    if (!root) return;

    const layerBtns = Array.from(root.querySelectorAll<HTMLButtonElement>("[data-arch-layer]"));
    const explodeBtn = root.querySelector<HTMLButtonElement>("[data-arch-explode]");
    const explodeLabel = root.querySelector<HTMLElement>("[data-arch-explode-label]");
    const detailTitle = root.querySelector<HTMLElement>("[data-arch-detail-title]");
    const detailSummary = root.querySelector<HTMLElement>("[data-arch-detail-summary]");
    const detailInvariant = root.querySelector<HTMLElement>("[data-arch-detail-invariant]");
    const openBtn = root.querySelector<HTMLButtonElement>("[data-desktop-open-terminal]");

    let currentManualExplode: boolean | null = manualExploded;

    const updateLayerUI = (idx: number) => {
      layerBtns.forEach((btn, i) => {
        const active = i === idx;
        btn.setAttribute("aria-pressed", String(active));
        btn.className = `text-left px-3.5 py-3 flex items-center justify-between gap-3 transition-colors cursor-pointer ${
          active
            ? "bg-[rgba(255,90,31,0.12)] text-[#EAEAEA]"
            : "bg-[#141414] text-[#A1A1AA] hover:bg-[#191919] hover:text-[#EAEAEA]"
        }`;
        const badge = btn.querySelector("[data-arch-layer-index]");
        if (badge) {
          badge.className = `font-mono text-xs px-1.5 py-0.5 border rounded-[2px] ${
            active
              ? "border-[#FF5A1F] text-[#FF8B42]"
              : "border-[rgba(234,234,234,0.14)] text-[#8E8E98]"
          }`;
        }
      });
      const spec = ARCHITECTURE_LAYERS[idx] || ARCHITECTURE_LAYERS[0];
      if (detailTitle) detailTitle.textContent = `${spec.index} · ${spec.title[locale]}`;
      if (detailSummary) detailSummary.textContent = spec.summary[locale];
      if (detailInvariant) detailInvariant.textContent = spec.invariant[locale];
    };

    const onLayerClick = (idx: number) => {
      sceneState.activeLayer = idx;
      if (currentManualExplode === null) {
        currentManualExplode = true;
        setManualExploded(true);
        sceneState.manualExplode = true;
      }
      updateLayerUI(idx);
      if (explodeLabel) explodeLabel.textContent = t.architecture.toggleAssembled;
      notifySceneUpdate();
    };

    const layerHandlers = layerBtns.map((btn, idx) => {
      const handler = () => onLayerClick(idx);
      btn.addEventListener("click", handler);
      return { btn, handler };
    });

    const onExplodeClick = () => {
      const next =
        currentManualExplode === null
          ? sceneState.scrollProgress < 0.38 || sceneState.scrollProgress > 0.60
          : !currentManualExplode;
      currentManualExplode = next;
      setManualExploded(next);
      sceneState.manualExplode = next;
      if (!next) {
        sceneState.activeLayer = -1;
      }
      if (explodeLabel) {
        explodeLabel.textContent =
          next === false ? t.architecture.toggleExploded : t.architecture.toggleAssembled;
      }
      notifySceneUpdate();
    };

    explodeBtn?.addEventListener("click", onExplodeClick);
    openBtn?.addEventListener("click", openExpanded);

    return () => {
      layerHandlers.forEach(({ btn, handler }) => btn.removeEventListener("click", handler));
      explodeBtn?.removeEventListener("click", onExplodeClick);
      openBtn?.removeEventListener("click", openExpanded);
    };
  }, [locale, openExpanded, t.architecture.toggleAssembled, t.architecture.toggleExploded]);

  const physicalButtons: PhysicalButtonConfig[] = React.useMemo(
    () => [
      {
        id: "power",
        label: playback.powerState === "off" ? t.workbench.btnPowerOn : t.workbench.btnPowerOff,
        pressed: playback.powerState !== "off",
        onTrigger: playback.togglePower,
      },
      {
        id: "prev",
        label: t.workbench.btnPrev,
        disabled: playback.powerState === "off",
        onTrigger: playback.prevCategory,
      },
      {
        id: "next",
        label: t.workbench.btnNext,
        disabled: playback.powerState === "off",
        onTrigger: playback.nextCategory,
      },
      {
        id: "playPause",
        label:
          playback.playbackState === "typing" || playback.playbackState === "output"
            ? t.workbench.pause
            : playback.playbackState === "paused"
              ? t.workbench.resume
              : playback.playbackState === "completed"
                ? t.workbench.replay
                : t.workbench.play,
        disabled: playback.powerState === "off",
        onTrigger: playback.togglePlayPause,
      },
    ],
    [
      playback.powerState,
      playback.playbackState,
      playback.togglePower,
      playback.prevCategory,
      playback.nextCategory,
      playback.togglePlayPause,
      t.workbench,
    ]
  );

  return (
    <>
      {stageMode === "webgl2" && (
        <React.Suspense fallback={null}>
          <DesktopMotion
            containerRef={containerRef}
            trackRef={trackRef}
            isDialogOpen={isDialogOpen}
            onResetExplode={resetExplode}
            pauseIfRunning={playback.pauseIfRunning}
          />
        </React.Suspense>
      )}

      <ObsidianStage
        altHero={t.hero.altHeroImage}
        altExploded={t.architecture.altExploded}
        onModeChange={setStageMode}
        physicalButtons={physicalButtons}
        screenOverlay={
          stageMode === "webgl2" && (
            <InteractiveTerminal
              locale={locale}
              playback={playback}
              variant="monitor"
              onExpand={openExpanded}
              expandButtonRef={desktopExpandBtnRef}
              muteLiveRegion={expandedOpen}
            />
          )
        }
      />

      <ExpandedTerminalDialog
        open={expandedOpen}
        locale={locale}
        playback={playback}
        onClose={closeExpanded}
        restoreFocusTo={workbenchOpenRef}
      />
    </>
  );
}
