import * as React from "react";
import * as THREE from "three";
import { Canvas } from "@react-three/fiber";
import { ContactShadows, Environment, Lightformer } from "@react-three/drei";
import { TerminalModel } from "./TerminalModel";
import { initTelemetry, notifySceneUpdate, sceneState } from "@/lib/motionConfig";

interface ThreeCanvasInnerProps {
  glbUrl: string;
  onFirstFrame: () => void;
  onAssetError: () => void;
  onContextLost: () => void;
  onContextRestored: () => void;
}

class R3FAssetErrorBoundary extends React.Component<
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

const cameraOptions = { fov: 38, near: 0.1, far: 40, position: [0.02, 0.22, 4.45] as [number, number, number] };
const rendererOptions = {
  antialias: true,
  alpha: false,
  powerPreference: "high-performance" as const,
  toneMapping: THREE.ACESFilmicToneMapping,
  toneMappingExposure: 1.18,
};
const monitorDpr: [number, number] = [1, 1.5];
// Controls use the projected DOM positions, so scroll alone never resizes the canvas.
const monitorResize = { scroll: false };

// Drei captures the cubemap again when its children change identity.
const StudioEnvironment = React.memo(function StudioEnvironment() {
  return (
    <Environment resolution={256} frames={1}>
      <Lightformer
        form="rect"
        intensity={2.4}
        color="#E8F0FA"
        position={[0, 4.5, 1.5]}
        rotation={[Math.PI / 2, 0, 0]}
        scale={[7, 3.5, 1]}
      />
      <Lightformer
        form="rect"
        intensity={2.1}
        color="#FF8B42"
        position={[4.2, 1.1, 0.8]}
        rotation={[0, -Math.PI / 2, 0]}
        scale={[4, 3.2, 1]}
      />
      <Lightformer
        form="rect"
        intensity={2.8}
        color="#9EC0F2"
        position={[-4.2, 1.2, 0.8]}
        rotation={[0, Math.PI / 2, 0]}
        scale={[4, 3.2, 1]}
      />
      <Lightformer
        form="rect"
        intensity={1.1}
        color="#DDE4F0"
        position={[0, -0.8, 4.5]}
        scale={[6, 2.4, 1]}
      />
      <Lightformer
        form="rect"
        intensity={0.7}
        color="#2A303C"
        position={[0, -3.5, 0.5]}
        rotation={[-Math.PI / 2, 0, 0]}
        scale={[8, 4, 1]}
      />
      <Lightformer
        form="rect"
        intensity={1.4}
        color="#9EC0F2"
        position={[0, 1.8, -4.0]}
        scale={[6, 3, 1]}
      />
    </Environment>
  );
});

// Capture after the model has resolved. A new context receives a new shadow target.
const StudioContactShadow = React.memo(function StudioContactShadow() {
  return (
    <ContactShadows
      position={[0, -1.03, 0]}
      opacity={0.55}
      scale={9}
      blur={2.4}
      far={2.5}
      resolution={256}
      frames={1}
      color="#000000"
    />
  );
});

function ThreeCanvasInner({
  glbUrl,
  onFirstFrame,
  onAssetError,
  onContextLost,
  onContextRestored,
}: ThreeCanvasInnerProps) {
    const [restoreEpoch, setRestoreEpoch] = React.useState(0);
    const cleanupRef = React.useRef<(() => void) | null>(null);

    React.useEffect(() => {
      return () => {
        cleanupRef.current?.();
        cleanupRef.current = null;
      };
    }, []);

    return (
    <Canvas
      frameloop="demand"
      dpr={monitorDpr}
      resize={monitorResize}
      camera={cameraOptions}
      gl={rendererOptions}
      onCreated={({ gl }) => {
        gl.setClearColor("#0C0C0C", 1);
        const canvas = gl.domElement;

        cleanupRef.current?.();
        const onLost = (e: Event) => {
          e.preventDefault();
          sceneState.webglMode = "context-lost";
          onContextLost();
        };
        const onRestored = () => {
          sceneState.webglMode = "webgl2";
          setRestoreEpoch((v) => v + 1);
          onContextRestored();
          notifySceneUpdate();
        };
        canvas.addEventListener("webglcontextlost", onLost);
        canvas.addEventListener("webglcontextrestored", onRestored);

        const telem = initTelemetry();
        telem.simulateContextLoss = () => {
          sceneState.webglMode = "context-lost";
          onContextLost();
          const ext = gl.getContext().getExtension("WEBGL_lose_context");
          if (ext) {
            try {
              ext.loseContext();
            } catch {
              // already handled synchronously
            }
          }
        };
        cleanupRef.current = () => {
          canvas.removeEventListener("webglcontextlost", onLost);
          canvas.removeEventListener("webglcontextrestored", onRestored);
          if (telem.simulateContextLoss) {
            delete telem.simulateContextLoss;
          }
        };
      }}
    >
      <color attach="background" args={["#0C0C0C"]} />
      <StudioEnvironment key={restoreEpoch} />

      <hemisphereLight args={["#3C4456", "#121216", 0.6]} />
      <directionalLight position={[0.6, 3.2, 2.8]} intensity={1.7} color="#EBF2FC" />
      <directionalLight position={[3.4, 1.2, 1.4]} intensity={2.1} color="#FF8B42" />
      <directionalLight position={[-3.4, 1.3, 1.2]} intensity={1.5} color="#9EC0F2" />

      <R3FAssetErrorBoundary onError={onAssetError}>
        <React.Suspense fallback={null}>
          <TerminalModel glbUrl={glbUrl} onFirstFrame={onFirstFrame} />
          <StudioContactShadow key={restoreEpoch} />
        </React.Suspense>
      </R3FAssetErrorBoundary>
    </Canvas>
  );
}

export default React.memo(ThreeCanvasInner);
