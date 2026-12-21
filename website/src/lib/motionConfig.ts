export type WebglMode =
  | "pending"
  | "webgl2"
  | "static-fallback"
  | "context-lost"
  | "asset-error"
  | "reduced-motion"
  | "mobile-static";

export type PlaybackState =
  | "idle"
  | "typing"
  | "output"
  | "paused"
  | "completed"
  | "reset";

export type MonitorPowerState = "on" | "waking" | "off";

export type PhysicalButtonId = "power" | "prev" | "next" | "playPause";

export interface ButtonRect {
  left: number;
  top: number;
  width: number;
  height: number;
}

export interface ProjectedScreenRect {
  left: number;
  top: number;
  width: number;
  height: number;
  plateauWidth: number;
  plateauHeight: number;
  visible: boolean;
  interactiveBlend: number;
  monitorWidthRatio: number;
  buttons: Record<PhysicalButtonId, ButtonRect>;
}

export interface SceneState {
  scrollProgress: number;
  activation: number;
  manualExplode: boolean | null;
  activeLayer: number; // -1 none, 0..3 for L1..L4
  pointerX: number;
  pointerY: number;
  activeScene: number;
  isVisible: boolean;
  webglMode: WebglMode;
  firstFrameRendered: boolean;
  interactiveBlend: number;
  playbackState: PlaybackState;
  monitorPower: MonitorPowerState;
  hoveredButton: PhysicalButtonId | null;
  pressedButton: PhysicalButtonId | null;
  screenRect: ProjectedScreenRect;
}

const ZERO_BTN: ButtonRect = { left: 0, top: 0, width: 0, height: 0 };

const DEFAULT_SCREEN_RECT: ProjectedScreenRect = {
  left: 0,
  top: 0,
  width: 0,
  height: 0,
  plateauWidth: 960,
  plateauHeight: 540,
  visible: false,
  interactiveBlend: 0,
  monitorWidthRatio: 0,
  buttons: {
    power: { ...ZERO_BTN },
    prev: { ...ZERO_BTN },
    next: { ...ZERO_BTN },
    playPause: { ...ZERO_BTN },
  },
};

export const sceneState: SceneState = {
  scrollProgress: 0,
  activation: 0,
  manualExplode: null,
  activeLayer: -1,
  pointerX: 0,
  pointerY: 0,
  activeScene: 1,
  isVisible: true,
  webglMode: "pending",
  firstFrameRendered: false,
  interactiveBlend: 0,
  playbackState: "idle",
  monitorPower: "on",
  hoveredButton: null,
  pressedButton: null,
  screenRect: { ...DEFAULT_SCREEN_RECT },
};

type InvalidateListener = () => void;
const listeners = new Set<InvalidateListener>();

export function subscribeInvalidate(fn: InvalidateListener): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

export function notifySceneUpdate(): void {
  listeners.forEach((fn) => fn());
}

type ScreenRectListener = (rect: ProjectedScreenRect) => void;
const screenRectListeners = new Set<ScreenRectListener>();

export function subscribeScreenRect(fn: ScreenRectListener): () => void {
  screenRectListeners.add(fn);
  fn(sceneState.screenRect);
  return () => {
    screenRectListeners.delete(fn);
  };
}

export function emitScreenRect(rect: ProjectedScreenRect): void {
  sceneState.screenRect = rect;
  sceneState.interactiveBlend = rect.interactiveBlend;
  screenRectListeners.forEach((fn) => fn(rect));
}

export interface StagePose {
  camPos: [number, number, number];
  lookAt: [number, number, number];
  termPos: [number, number, number];
  termYaw: number;
  termPitch: number;
  explode: number;
  interactiveBlend: number;
}

interface Keyframe {
  t: number;
  pose: StagePose;
}

const KEYFRAMES: Keyframe[] = [
  // 0.00: Hero
  {
    t: 0.0,
    pose: {
      camPos: [0.02, 0.22, 4.45],
      lookAt: [-0.08, -0.02, 0.0],
      termPos: [0.94, -0.04, 0.0],
      termYaw: -0.42,
      termPitch: 0.04,
      explode: 0.0,
      interactiveBlend: 0.0,
    },
  },
  // 0.13: Scene 03 Product Reveal
  {
    t: 0.13,
    pose: {
      camPos: [-0.08, 0.16, 3.75],
      lookAt: [-0.04, 0.0, 0.0],
      termPos: [0.58, -0.02, 0.0],
      termYaw: -0.18,
      termPitch: 0.02,
      explode: 0.0,
      interactiveBlend: 0.0,
    },
  },
  // 0.25: Scene 04 Inside the Terminal
  {
    t: 0.25,
    pose: {
      camPos: [-0.14, 0.06, 2.72],
      lookAt: [-0.14, 0.01, 0.0],
      termPos: [0.46, -0.02, 0.0],
      termYaw: -0.06,
      termPitch: 0.0,
      explode: 0.0,
      interactiveBlend: 0.0,
    },
  },
  // 0.33: Pre-explode transition
  {
    t: 0.33,
    pose: {
      camPos: [-0.20, 0.12, 2.95],
      lookAt: [-0.10, 0.01, 0.0],
      termPos: [0.48, -0.02, 0.0],
      termYaw: -0.04,
      termPitch: 0.0,
      explode: 0.0,
      interactiveBlend: 0.0,
    },
  },
  // 0.45 - 0.56: Scene 05 Exploded Architecture
  {
    t: 0.45,
    pose: {
      camPos: [-2.45, 0.98, 3.85],
      lookAt: [0.35, 0.0, -0.22],
      termPos: [0.78, 0.0, 0.0],
      termYaw: 0.28,
      termPitch: 0.03,
      explode: 1.0,
      interactiveBlend: 0.0,
    },
  },
  {
    t: 0.56,
    pose: {
      camPos: [-2.35, 0.94, 3.80],
      lookAt: [0.35, 0.0, -0.22],
      termPos: [0.78, 0.0, 0.0],
      termYaw: 0.32,
      termPitch: 0.02,
      explode: 1.0,
      interactiveBlend: 0.0,
    },
  },
  // 0.64: Scene 06 / Scene A — Reassembly & Return
  {
    t: 0.64,
    pose: {
      camPos: [0.04, 0.16, 4.05],
      lookAt: [0.0, 0.02, 0.0],
      termPos: [0.22, -0.01, 0.0],
      termYaw: -0.16,
      termPitch: 0.02,
      explode: 0.0,
      interactiveBlend: 0.0,
    },
  },
  // 0.72: Scene B — Approach
  {
    t: 0.72,
    pose: {
      camPos: [0.0, 0.08, 3.45],
      lookAt: [0.0, 0.08, 0.0],
      termPos: [0.0, 0.0, 0.0],
      termYaw: -0.03,
      termPitch: 0.0,
      explode: 0.0,
      interactiveBlend: 0.0,
    },
  },
  // 0.76 - 0.90: Scene C / D / E — Interactive Monitor Plateau (front-facing, centered)
  {
    t: 0.76,
    pose: {
      camPos: [0.0, 0.08, 3.25],
      lookAt: [0.0, 0.08, 0.0],
      termPos: [0.0, 0.0, 0.0],
      termYaw: 0.0,
      termPitch: 0.0,
      explode: 0.0,
      interactiveBlend: 1.0,
    },
  },
  {
    t: 0.90,
    pose: {
      camPos: [0.0, 0.08, 3.25],
      lookAt: [0.0, 0.08, 0.0],
      termPos: [0.0, 0.0, 0.0],
      termYaw: 0.0,
      termPitch: 0.0,
      explode: 0.0,
      interactiveBlend: 1.0,
    },
  },
  // 0.94: Scene F — Departure begin
  {
    t: 0.94,
    pose: {
      camPos: [0.0, 0.10, 3.55],
      lookAt: [0.0, 0.06, 0.0],
      termPos: [0.0, 0.0, 0.0],
      termYaw: -0.05,
      termPitch: 0.01,
      explode: 0.0,
      interactiveBlend: 0.0,
    },
  },
  // 1.00: Scene F — Departure complete
  {
    t: 1.0,
    pose: {
      camPos: [0.04, 0.18, 4.30],
      lookAt: [-0.04, 0.0, 0.0],
      termPos: [0.32, -0.02, 0.0],
      termYaw: -0.22,
      termPitch: 0.03,
      explode: 0.0,
      interactiveBlend: 0.0,
    },
  },
];

function lerp(a: number, b: number, t: number): number {
  return a + (b - a) * t;
}

function smoothstep(t: number): number {
  const c = Math.max(0, Math.min(1, t));
  return c * c * (3 - 2 * c);
}

export function computeInteractiveCamZ(aspect: number): number {
  const safeAspect = Math.max(0.8, Math.min(2.6, aspect || 1.6));
  // Keep monitor ~75-85% of viewport width while clearing 64px top nav + plinth
  return Math.max(3.15, Math.min(3.85, 4.95 / safeAspect));
}

export function evaluateStagePose(
  scrollProgress: number,
  manualExplode: boolean | null,
  aspect = 16 / 10
): StagePose {
  const p = Math.max(0, Math.min(1, scrollProgress));
  let k0 = KEYFRAMES[0];
  let k1 = KEYFRAMES[KEYFRAMES.length - 1];
  for (let i = 0; i < KEYFRAMES.length - 1; i++) {
    if (p >= KEYFRAMES[i].t && p <= KEYFRAMES[i + 1].t) {
      k0 = KEYFRAMES[i];
      k1 = KEYFRAMES[i + 1];
      break;
    }
  }
  const span = Math.max(1e-5, k1.t - k0.t);
  const u = smoothstep((p - k0.t) / span);

  const interactiveCamZ = computeInteractiveCamZ(aspect);
  const k0CamZ = k0.pose.interactiveBlend > 0.5 ? interactiveCamZ : k0.pose.camPos[2];
  const k1CamZ = k1.pose.interactiveBlend > 0.5 ? interactiveCamZ : k1.pose.camPos[2];

  return {
    camPos: [
      lerp(k0.pose.camPos[0], k1.pose.camPos[0], u),
      lerp(k0.pose.camPos[1], k1.pose.camPos[1], u),
      lerp(k0CamZ, k1CamZ, u),
    ],
    lookAt: [
      lerp(k0.pose.lookAt[0], k1.pose.lookAt[0], u),
      lerp(k0.pose.lookAt[1], k1.pose.lookAt[1], u),
      lerp(k0.pose.lookAt[2], k1.pose.lookAt[2], u),
    ],
    termPos: [
      lerp(k0.pose.termPos[0], k1.pose.termPos[0], u),
      lerp(k0.pose.termPos[1], k1.pose.termPos[1], u),
      lerp(k0.pose.termPos[2], k1.pose.termPos[2], u),
    ],
    termYaw: lerp(k0.pose.termYaw, k1.pose.termYaw, u),
    termPitch: lerp(k0.pose.termPitch, k1.pose.termPitch, u),
    explode:
      manualExplode !== null
        ? manualExplode
          ? 1.0
          : 0.0
        : lerp(k0.pose.explode, k1.pose.explode, u),
    interactiveBlend: lerp(k0.pose.interactiveBlend, k1.pose.interactiveBlend, u),
  };
}

export interface StageTelemetry {
  getState: () => SceneState;
  rendererInfo: {
    triangles: number;
    calls: number;
    geometries: number;
    textures: number;
    programs: number;
  };
  renderedFrames: number;
  frameTimesMs: number[];
  simulateContextLoss?: () => void;
}

declare global {
  interface Window {
    __CTFSHITCLI_STAGE__?: StageTelemetry;
  }
}

export function initTelemetry(): StageTelemetry {
  if (typeof window !== "undefined") {
    if (!window.__CTFSHITCLI_STAGE__) {
      window.__CTFSHITCLI_STAGE__ = {
        getState: () => ({ ...sceneState }),
        rendererInfo: { triangles: 0, calls: 0, geometries: 0, textures: 0, programs: 0 },
        renderedFrames: 0,
        frameTimesMs: [],
      };
    }
    return window.__CTFSHITCLI_STAGE__;
  }
  return {
    getState: () => ({ ...sceneState }),
    rendererInfo: { triangles: 0, calls: 0, geometries: 0, textures: 0, programs: 0 },
    renderedFrames: 0,
    frameTimesMs: [],
  };
}
