import * as React from "react";
import {
  initTelemetry,
  notifySceneUpdate,
  sceneState,
  subscribeScreenRect,
  type PhysicalButtonId,
  type WebglMode,
} from "@/lib/motionConfig";
import { withBase } from "@/lib/utils";

const ThreeCanvasInner = React.lazy(() => import("./ThreeCanvasInner"));

class ModelErrorBoundary extends React.Component<
  { onError: () => void; children: React.ReactNode },
  { hasError: boolean }
> {
  constructor(props: { onError: () => void; children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false };
  }
  static getDerivedStateFromError() {
    return { hasError: true };
  }
  componentDidCatch() {
    this.props.onError();
  }
  render() {
    if (this.state.hasError) return null;
    return this.props.children;
  }
}

function detectWebGL2(): boolean {
  if (typeof window === "undefined") return false;
  try {
    const canvas = document.createElement("canvas");
    const gl = canvas.getContext("webgl2");
    const ok = !!(window.WebGL2RenderingContext && gl);
    if (gl) {
      gl.getExtension("WEBGL_lose_context")?.loseContext();
    }
    return ok;
  } catch {
    return false;
  }
}

export interface PhysicalButtonConfig {
  id: PhysicalButtonId;
  label: string;
  pressed?: boolean;
  disabled?: boolean;
  onTrigger: () => void;
}

interface ObsidianStageProps {
  altHero: string;
  altExploded: string;
  fallbackExploded?: boolean;
  screenOverlay?: React.ReactNode;
  physicalButtons?: PhysicalButtonConfig[];
  onModeChange?: (mode: WebglMode) => void;
}

export function ObsidianStage({
  altHero,
  altExploded,
  fallbackExploded = false,
  screenOverlay,
  physicalButtons,
  onModeChange,
}: ObsidianStageProps) {
  const containerRef = React.useRef<HTMLDivElement>(null);
  const overlayRef = React.useRef<HTMLDivElement>(null);
  const vignetteRef = React.useRef<HTMLDivElement>(null);
  const btnLayerRef = React.useRef<HTMLDivElement>(null);
  const btnRefs = React.useRef<Record<PhysicalButtonId, HTMLButtonElement | null>>({
    power: null,
    prev: null,
    next: null,
    playPause: null,
  });
  const [hoveredTip, setHoveredTip] = React.useState<PhysicalButtonId | null>(null);
  const pulseTimerRef = React.useRef<number | null>(null);
  const lastPlateauRef = React.useRef({ w: -1, h: -1 });
  const webGLDetected = React.useRef(false);
  const [canUseWebGL, setCanUseWebGL] = React.useState(false);
  const [canvasReady, setCanvasReady] = React.useState(false);
  const [fallbackReason, setFallbackReason] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!hoveredTip) return;
    const onWinKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setHoveredTip(null);
    };
    window.addEventListener("keydown", onWinKey);
    return () => window.removeEventListener("keydown", onWinKey);
  }, [hoveredTip]);

  React.useEffect(() => {
    return () => {
      if (pulseTimerRef.current !== null) {
        window.clearTimeout(pulseTimerRef.current);
      }
      sceneState.hoveredButton = null;
      sceneState.pressedButton = null;
    };
  }, []);

  React.useEffect(() => {
    return subscribeScreenRect((rect) => {
      const webglActive = canUseWebGL && canvasReady && !fallbackReason;
      if (overlayRef.current) {
        const el = overlayRef.current;
        const active = rect.visible && rect.interactiveBlend > 0.2 && webglActive;
        const pw = Math.max(1, rect.plateauWidth || rect.width || 960);
        const ph = Math.max(1, rect.plateauHeight || rect.height || 540);
        if (lastPlateauRef.current.w !== pw || lastPlateauRef.current.h !== ph) {
          lastPlateauRef.current = { w: pw, h: ph };
          el.style.width = `${pw}px`;
          el.style.height = `${ph}px`;
        }
        const rawSx = rect.width / pw;
        const rawSy = rect.height / ph;
        const sx = Math.abs(rawSx - 1) < 0.002 ? 1 : rawSx;
        const sy = Math.abs(rawSy - 1) < 0.002 ? 1 : rawSy;
        el.style.transform = `translate3d(${rect.left}px, ${rect.top}px, 0) scale(${sx}, ${sy})`;
        const opacity = active
          ? Math.min(1, Math.max(0, (rect.interactiveBlend - 0.25) / 0.55))
          : 0;
        el.style.opacity = String(opacity);
        const interactive = opacity > 0.85;
        el.style.pointerEvents = interactive ? "auto" : "none";
        el.inert = !interactive;
        el.style.visibility = opacity > 0.01 ? "visible" : "hidden";
      }
      if (vignetteRef.current) {
        vignetteRef.current.style.opacity = String(
          Math.max(0, 1 - rect.interactiveBlend * 1.15)
        );
      }
      if (btnLayerRef.current) {
        const btnsVisible = rect.interactiveBlend > 0.7 && webglActive;
        btnLayerRef.current.style.visibility = btnsVisible ? "visible" : "hidden";
        btnLayerRef.current.style.opacity = btnsVisible ? "1" : "0";
        if (!btnsVisible && (sceneState.hoveredButton || sceneState.pressedButton)) {
          sceneState.hoveredButton = null;
          sceneState.pressedButton = null;
          setHoveredTip(null);
        }
        (["power", "prev", "next", "playPause"] as PhysicalButtonId[]).forEach(
          (id) => {
            const b = btnRefs.current[id];
            const br = rect.buttons?.[id];
            if (b && br) {
              b.style.width = `${Math.max(24, br.width)}px`;
              b.style.height = `${Math.max(24, br.height)}px`;
              b.style.transform = `translate3d(${br.left}px, ${br.top}px, 0)`;
              b.style.pointerEvents = btnsVisible ? "auto" : "none";
            }
          }
        );
      }
    });
  }, [canUseWebGL, canvasReady, fallbackReason]);

  React.useEffect(() => {
    initTelemetry();
    const evaluateEligibility = () => {
      const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      const isDesktop = window.matchMedia("(min-width: 1024px)").matches;

      if (reduced) {
        sceneState.webglMode = "reduced-motion";
        onModeChange?.("reduced-motion");
        setCanUseWebGL(false);
        setFallbackReason("reduced-motion");
        return;
      }
      if (!isDesktop) {
        sceneState.webglMode = "mobile-static";
        onModeChange?.("mobile-static");
        setCanUseWebGL(false);
        setFallbackReason("mobile-static");
        return;
      }
      if (!webGLDetected.current && !detectWebGL2()) {
        sceneState.webglMode = "static-fallback";
        onModeChange?.("static-fallback");
        setCanUseWebGL(false);
        setFallbackReason("no-webgl");
        return;
      }
      webGLDetected.current = true;
      sceneState.webglMode = "webgl2";
      onModeChange?.("webgl2");
      setFallbackReason(null);
      setCanUseWebGL(true);
    };

    evaluateEligibility();
    const mqWidth = window.matchMedia("(min-width: 1024px)");
    const mqMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    mqWidth.addEventListener("change", evaluateEligibility);
    mqMotion.addEventListener("change", evaluateEligibility);
    return () => {
      mqWidth.removeEventListener("change", evaluateEligibility);
      mqMotion.removeEventListener("change", evaluateEligibility);
    };
  }, []);

  // Offscreen & background tab suspension
  React.useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    let isIntersecting = true;

    const io = new IntersectionObserver(
      ([entry]) => {
        isIntersecting = entry.isIntersecting;
        sceneState.isVisible = isIntersecting && !document.hidden;
        if (sceneState.isVisible) notifySceneUpdate();
      },
      { threshold: 0.05 }
    );
    io.observe(el);

    const onVis = () => {
      sceneState.isVisible = isIntersecting && !document.hidden;
      if (sceneState.isVisible) notifySceneUpdate();
    };
    document.addEventListener("visibilitychange", onVis);

    return () => {
      io.disconnect();
      document.removeEventListener("visibilitychange", onVis);
    };
  }, []);

  const handleFirstFrame = React.useCallback(() => setCanvasReady(true), []);
  const handleAssetError = React.useCallback(() => {
    sceneState.webglMode = "asset-error";
    onModeChange?.("asset-error");
    setFallbackReason("asset-error");
    setCanvasReady(false);
  }, [onModeChange]);
  const handleContextLost = React.useCallback(() => {
    onModeChange?.("context-lost");
    setFallbackReason("context-lost");
    setCanvasReady(false);
  }, [onModeChange]);
  const handleContextRestored = React.useCallback(() => {
    onModeChange?.("webgl2");
    setFallbackReason(null);
    setCanvasReady(true);
  }, [onModeChange]);

  const glbUrl = withBase("/models/obsidian_terminal_v2.glb");
  const posterSrc = fallbackExploded
    ? withBase("/images/fallback_exploded.webp")
    : withBase("/images/fallback_hero.webp");
  const posterSrcSet = fallbackExploded
    ? `${withBase("/images/fallback_exploded_800.webp")} 800w, ${withBase("/images/fallback_exploded.webp")} 1280w`
    : `${withBase("/images/fallback_hero_800.webp")} 800w, ${withBase("/images/fallback_hero.webp")} 1280w`;

  const showWebGL = canUseWebGL && (!fallbackReason || fallbackReason === "context-lost");

  const triggerPhysicalPulse = (id: PhysicalButtonId, cb: () => void) => {
    sceneState.pressedButton = id;
    notifySceneUpdate();
    cb();
    if (pulseTimerRef.current !== null) {
      window.clearTimeout(pulseTimerRef.current);
    }
    pulseTimerRef.current = window.setTimeout(() => {
      if (sceneState.pressedButton === id) {
        sceneState.pressedButton = null;
        notifySceneUpdate();
      }
      pulseTimerRef.current = null;
    }, 110);
  };

  return (
    <div
      ref={containerRef}
      className="relative w-full h-full overflow-hidden bg-[#0C0C0C]"
      data-webgl-mode={sceneState.webglMode}
    >
      {/* Immediate LCP studio render / resilient fallback */}
      <img
        src={posterSrc}
        srcSet={posterSrcSet}
        sizes="(max-width: 1023px) 100vw, 64vw"
        alt={fallbackExploded ? altExploded : altHero}
        width={1280}
        height={800}
        fetchPriority="high"
        decoding="sync"
        className={`absolute inset-y-0 right-0 w-full lg:w-[64%] h-full object-cover object-center lg:object-contain lg:pr-8 transition-opacity duration-300 pointer-events-none select-none ${
          showWebGL && canvasReady && !fallbackReason ? "opacity-0" : "opacity-100"
        }`}
        style={{
          WebkitMaskImage:
            "linear-gradient(to right, transparent 0%, rgba(0,0,0,0.92) 18%, black 100%)",
          maskImage:
            "linear-gradient(to right, transparent 0%, rgba(0,0,0,0.92) 18%, black 100%)",
        }}
      />

      {showWebGL && (
        <div
          className={`absolute inset-0 transition-opacity duration-300 ${
            canvasReady ? "opacity-100" : "opacity-0"
          }`}
        >
          <ModelErrorBoundary onError={handleAssetError}>
            <React.Suspense fallback={null}>
              <ThreeCanvasInner
                glbUrl={glbUrl}
                onFirstFrame={handleFirstFrame}
                onAssetError={handleAssetError}
                onContextLost={handleContextLost}
                onContextRestored={handleContextRestored}
              />
            </React.Suspense>
          </ModelErrorBoundary>
        </div>
      )}

      {/* Quiet radial/left vignette so foreground hero typography stays crisp (fades out when monitor centers) */}
      <div
        ref={vignetteRef}
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#0C0C0C]/88 via-[#0C0C0C]/35 to-transparent lg:from-[#0C0C0C]/85 lg:via-[#0C0C0C]/25 lg:to-transparent"
      />

      {/* Projected DOM interactive terminal aligned directly inside physical 3D Display_Surface */}
      {screenOverlay && (
        <div
          ref={overlayRef}
          data-screen-overlay="true"
          inert
          className="absolute top-0 left-0 z-20 overflow-hidden"
          style={{
            opacity: 0,
            visibility: "hidden",
            pointerEvents: "none",
            transformOrigin: "top left",
          }}
        >
          {screenOverlay}
        </div>
      )}

      {/* Projected accessible hit targets synced 1:1 to Hardware_Keycap_00..03 */}
      {physicalButtons && physicalButtons.length > 0 && (
        <div
          ref={btnLayerRef}
          data-physical-buttons="true"
          className="absolute inset-0 z-30 pointer-events-none"
          style={{ opacity: 0, visibility: "hidden" }}
        >
          {physicalButtons.map((btn) => (
            <button
              key={btn.id}
              ref={(el) => {
                btnRefs.current[btn.id] = el;
              }}
              type="button"
              data-physical-button={btn.id}
              aria-label={btn.label}
              aria-pressed={btn.pressed}
              disabled={btn.disabled}
              onPointerEnter={() => {
                if (btn.disabled) return;
                sceneState.hoveredButton = btn.id;
                setHoveredTip(btn.id);
                notifySceneUpdate();
              }}
              onFocus={() => {
                sceneState.hoveredButton = btn.id;
                setHoveredTip(btn.id);
                notifySceneUpdate();
              }}
              onPointerDown={(e) => {
                if (btn.disabled || (e.button !== 0 && e.pointerType === "mouse")) return;
                sceneState.pressedButton = btn.id;
                notifySceneUpdate();
              }}
              onPointerUp={() => {
                if (sceneState.pressedButton === btn.id) {
                  sceneState.pressedButton = null;
                  notifySceneUpdate();
                }
              }}
              onPointerLeave={() => {
                if (sceneState.hoveredButton === btn.id) sceneState.hoveredButton = null;
                if (sceneState.pressedButton === btn.id) sceneState.pressedButton = null;
                setHoveredTip((cur) => (cur === btn.id ? null : cur));
                notifySceneUpdate();
              }}
              onPointerCancel={() => {
                if (sceneState.hoveredButton === btn.id) sceneState.hoveredButton = null;
                if (sceneState.pressedButton === btn.id) sceneState.pressedButton = null;
                setHoveredTip((cur) => (cur === btn.id ? null : cur));
                notifySceneUpdate();
              }}
              onBlur={() => {
                if (sceneState.hoveredButton === btn.id) sceneState.hoveredButton = null;
                if (sceneState.pressedButton === btn.id) sceneState.pressedButton = null;
                setHoveredTip((cur) => (cur === btn.id ? null : cur));
                notifySceneUpdate();
              }}
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  setHoveredTip(null);
                }
              }}
              onClick={() => {
                if (btn.disabled) return;
                triggerPhysicalPulse(btn.id, btn.onTrigger);
              }}
              className="absolute top-0 left-0 bg-transparent border-0 p-0 cursor-pointer rounded-[2px] focus-visible:outline-2 focus-visible:outline-[#FF8B42] focus-visible:outline-offset-2"
              style={{ transformOrigin: "top left", pointerEvents: "none" }}
            >
              {hoveredTip === btn.id && (
                <span
                  role="tooltip"
                  className="pointer-events-none absolute bottom-[calc(100%+8px)] left-1/2 -translate-x-1/2 whitespace-nowrap border border-[rgba(255,90,31,0.45)] bg-[#0C0C0C]/95 px-2 py-0.5 font-mono text-[10px] text-[#EAEAEA] shadow-[0_6px_18px_rgba(0,0,0,0.8)]"
                >
                  {btn.label}
                </span>
              )}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
