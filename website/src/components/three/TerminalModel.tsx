import * as React from "react";
import * as THREE from "three";
import { useFrame, useThree } from "@react-three/fiber";
import { useGLTF } from "@react-three/drei";
import {
  emitScreenRect,
  evaluateStagePose,
  initTelemetry,
  sceneState,
  subscribeInvalidate,
  type ButtonRect,
  type PhysicalButtonId,
} from "@/lib/motionConfig";

const EXPLODE_Z_OFFSETS: Record<string, number> = {
  Front_Bezel_Assembly: 0.96,
  Status_LED_Bar: 0.96,
  Display_Glass: 0.74,
  Display_Surface: 0.56,
  Ember_Cursor_Filament: 0.56,
  Internal_Frame_Chassis: 0.30,
  Layer_01_Command_Interface: 0.14,
  Layer_02_Workspace_Org: -0.08,
  Layer_03_Local_Storage: -0.32,
  Layer_04_Output_Docs: -0.56,
  Copper_Side_Rails: -0.20,
  Chassis_Outer_Shell: -0.86,
  Rear_Backplate_Heatsink: -1.04,
};

const LAYER_NODE_NAMES = [
  "Layer_01_Command_Interface",
  "Layer_02_Workspace_Org",
  "Layer_03_Local_Storage",
  "Layer_04_Output_Docs",
];

const KEYCAP_MAPPING: { nodeName: string; id: PhysicalButtonId }[] = [
  { nodeName: "Hardware_Keycap_00", id: "power" },
  { nodeName: "Hardware_Keycap_01", id: "prev" },
  { nodeName: "Hardware_Keycap_02", id: "next" },
  { nodeName: "Hardware_Keycap_03", id: "playPause" },
];

// Display_Surface cavity bounds tucked right up to the ±1.16 inner Bezel_Left/Right edges
const SCREEN_CORNERS_LOCAL = [
  new THREE.Vector3(-1.158, 0.688, 0.072),
  new THREE.Vector3(1.158, 0.688, 0.072),
  new THREE.Vector3(-1.158, -0.665, 0.072),
  new THREE.Vector3(1.158, -0.665, 0.072),
];
const CHASSIS_LEFT_LOCAL = new THREE.Vector3(-1.4525, 0.015, 0.0);
const CHASSIS_RIGHT_LOCAL = new THREE.Vector3(1.4525, 0.015, 0.0);

type IconKind = "power" | "prev" | "next" | "play" | "pause";

function createButtonIconTexture(kind: IconKind): THREE.CanvasTexture {
  const canvas = document.createElement("canvas");
  canvas.width = 128;
  canvas.height = 128;
  const ctx = canvas.getContext("2d");
  if (ctx) {
    ctx.clearRect(0, 0, 128, 128);
    ctx.strokeStyle = "#FFFFFF";
    ctx.fillStyle = "#FFFFFF";
    ctx.lineWidth = 10;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";

    if (kind === "power") {
      ctx.beginPath();
      ctx.arc(64, 68, 30, -Math.PI * 0.28, Math.PI * 1.28, false);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(64, 26);
      ctx.lineTo(64, 58);
      ctx.stroke();
    } else if (kind === "prev") {
      ctx.beginPath();
      ctx.moveTo(76, 34);
      ctx.lineTo(44, 64);
      ctx.lineTo(76, 94);
      ctx.stroke();
    } else if (kind === "next") {
      ctx.beginPath();
      ctx.moveTo(52, 34);
      ctx.lineTo(84, 64);
      ctx.lineTo(52, 94);
      ctx.stroke();
    } else if (kind === "play") {
      ctx.beginPath();
      ctx.moveTo(46, 32);
      ctx.lineTo(92, 64);
      ctx.lineTo(46, 96);
      ctx.closePath();
      ctx.fill();
    } else if (kind === "pause") {
      ctx.fillRect(42, 34, 15, 60);
      ctx.fillRect(71, 34, 15, 60);
    }
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

interface TerminalModelProps {
  glbUrl: string;
  onFirstFrame?: () => void;
}

export function TerminalModel({ glbUrl, onFirstFrame }: TerminalModelProps) {
  const gltf = useGLTF(glbUrl, false);
  const { camera, gl, invalidate, size } = useThree();
  const groupRef = React.useRef<THREE.Group>(null);
  const firstFrameSent = React.useRef(false);

  const iconResources = React.useMemo(() => {
    const textures: Record<IconKind, THREE.CanvasTexture> = {
      power: createButtonIconTexture("power"),
      prev: createButtonIconTexture("prev"),
      next: createButtonIconTexture("next"),
      play: createButtonIconTexture("play"),
      pause: createButtonIconTexture("pause"),
    };
    const geometry = new THREE.PlaneGeometry(0.58, 0.72);
    return { textures, geometry };
  }, []);

  const clonedScene = React.useMemo(() => {
    const clone = gltf.scene.clone(true);
    clone.traverse((obj) => {
      if ((obj as THREE.Mesh).isMesh) {
        const mesh = obj as THREE.Mesh;
        mesh.castShadow = true;
        mesh.receiveShadow = true;
        if (mesh.material) {
          if (Array.isArray(mesh.material)) {
            mesh.material = mesh.material.map((m) => m.clone());
          } else {
            mesh.material = mesh.material.clone();
          }
        }
      }
    });
    return clone;
  }, [gltf.scene]);

  const nodeMap = React.useMemo(() => {
    const map = new Map<string, { obj: THREE.Object3D; baseZ: number }>();
    Object.keys(EXPLODE_Z_OFFSETS).forEach((name) => {
      const obj = clonedScene.getObjectByName(name);
      if (obj) {
        map.set(name, { obj, baseZ: obj.position.z });
      }
    });
    return map;
  }, [clonedScene]);

  const keycaps = React.useMemo(() => {
    const entries: {
      id: PhysicalButtonId;
      obj: THREE.Object3D;
      baseZ: number;
      capMat: THREE.MeshStandardMaterial | null;
      iconMat: THREE.MeshBasicMaterial;
      iconMesh: THREE.Mesh;
    }[] = [];

    KEYCAP_MAPPING.forEach(({ nodeName, id }) => {
      const obj = clonedScene.getObjectByName(nodeName);
      if (!obj) return;
      obj.userData.buttonId = id;
      let capMat: THREE.MeshStandardMaterial | null = null;
      if ((obj as THREE.Mesh).isMesh) {
        capMat = (obj as THREE.Mesh).material as THREE.MeshStandardMaterial;
      }
      const initialIcon: IconKind =
        id === "playPause" ? "play" : (id as IconKind);
      const iconMat = new THREE.MeshBasicMaterial({
        map: iconResources.textures[initialIcon],
        color: new THREE.Color("#EAEAEA"),
        transparent: true,
        opacity: 0.78,
        depthWrite: false,
      });
      const iconMesh = new THREE.Mesh(iconResources.geometry, iconMat);
      iconMesh.position.set(0, 0, 0.54);
      iconMesh.renderOrder = 2;
      obj.add(iconMesh);

      entries.push({
        id,
        obj,
        baseZ: obj.position.z,
        capMat,
        iconMat,
        iconMesh,
      });
    });

    return entries;
  }, [clonedScene, iconResources]);

  const emberSpineMaterials = React.useMemo(() => {
    const mats: THREE.MeshStandardMaterial[] = [];
    ["Ember_Cursor_Filament", "Ember_Core_Spine"].forEach((n) => {
      const obj = clonedScene.getObjectByName(n);
      if (obj) {
        obj.traverse((child) => {
          if ((child as THREE.Mesh).isMesh) {
            const m = (child as THREE.Mesh).material as THREE.MeshStandardMaterial;
            if (m && m.emissiveIntensity !== undefined) {
              mats.push(m);
            }
          }
        });
      }
    });
    return mats;
  }, [clonedScene]);

  const statusLedMaterials = React.useMemo(() => {
    const mats: THREE.MeshStandardMaterial[] = [];
    const obj = clonedScene.getObjectByName("Status_LED_Bar");
    if (obj) {
      obj.traverse((child) => {
        if ((child as THREE.Mesh).isMesh) {
          const m = (child as THREE.Mesh).material as THREE.MeshStandardMaterial;
          if (m && m.emissive) {
            mats.push(m);
          }
        }
      });
    }
    return mats;
  }, [clonedScene]);

  const copperRailMaterials = React.useMemo(() => {
    const mats: THREE.MeshStandardMaterial[] = [];
    const obj = clonedScene.getObjectByName("Copper_Side_Rails");
    if (obj) {
      obj.traverse((child) => {
        if ((child as THREE.Mesh).isMesh) {
          const m = (child as THREE.Mesh).material as THREE.MeshStandardMaterial;
          if (m && m.emissive) {
            mats.push(m);
          }
        }
      });
    }
    return mats;
  }, [clonedScene]);

  const displaySurfaceMaterials = React.useMemo(() => {
    const mats: THREE.MeshStandardMaterial[] = [];
    const obj = clonedScene.getObjectByName("Display_Surface");
    if (obj) {
      obj.traverse((child) => {
        if ((child as THREE.Mesh).isMesh) {
          const m = (child as THREE.Mesh).material as THREE.MeshStandardMaterial;
          if (m && m.emissive) {
            mats.push(m);
          }
        }
      });
    }
    return mats;
  }, [clonedScene]);

  const bakedCursorObj = React.useMemo(
    () => clonedScene.getObjectByName("Ember_Cursor_Filament") ?? null,
    [clonedScene]
  );

  const layerMaterials = React.useMemo(() => {
    return LAYER_NODE_NAMES.map((name) => {
      const mats: THREE.MeshStandardMaterial[] = [];
      const obj = clonedScene.getObjectByName(name);
      if (obj) {
        obj.traverse((child) => {
          if ((child as THREE.Mesh).isMesh) {
            const m = (child as THREE.Mesh).material as THREE.MeshStandardMaterial;
            if (m && m.emissive) {
              mats.push(m);
            }
          }
        });
      }
      return mats;
    });
  }, [clonedScene]);

  React.useEffect(() => {
    const unsub = subscribeInvalidate(() => {
      if (sceneState.isVisible) {
        invalidate();
      }
    });
    invalidate();
    return unsub;
  }, [invalidate]);

  React.useEffect(() => {
    if (sceneState.isVisible) {
      invalidate();
    }
  }, [size.width, size.height, invalidate]);

  // Dispose cloned materials & procedural button icon textures/geometry on unmount
  React.useEffect(() => {
    return () => {
      Object.values(iconResources.textures).forEach((t) => t.dispose());
      iconResources.geometry.dispose();
      clonedScene.traverse((obj) => {
        if ((obj as THREE.Mesh).isMesh) {
          const mesh = obj as THREE.Mesh;
          if (Array.isArray(mesh.material)) {
            mesh.material.forEach((m) => m.dispose());
          } else if (mesh.material) {
            mesh.material.dispose();
          }
        }
      });
    };
  }, [clonedScene, iconResources]);

  const damped = React.useRef({
    camX: 0.02,
    camY: 0.22,
    camZ: 4.45,
    lookX: -0.08,
    lookY: -0.02,
    lookZ: 0.0,
    termX: 0.94,
    termY: -0.04,
    termZ: 0.0,
    yaw: -0.42,
    pitch: 0.04,
    explode: 0.0,
    activation: 0.0,
    interactiveBlend: 0.0,
    btnDepth: {
      power: 0,
      prev: 0,
      next: 0,
      playPause: 0,
    } as Record<PhysicalButtonId, number>,
  });

  const lookTargetVec = React.useMemo(() => new THREE.Vector3(), []);
  const projScratch = React.useMemo(
    () => Array.from({ length: 14 }, () => new THREE.Vector3()),
    []
  );
  const plateauSize = React.useMemo(() => {
    const aspect = size.width / Math.max(1, size.height);
    const pose = evaluateStagePose(0.83, null, aspect);
    const tmpCam = new THREE.PerspectiveCamera(38, aspect, 0.1, 40);
    tmpCam.position.set(pose.camPos[0], pose.camPos[1], pose.camPos[2]);
    tmpCam.lookAt(pose.lookAt[0], pose.lookAt[1], pose.lookAt[2]);
    tmpCam.updateMatrixWorld(true);
    tmpCam.updateProjectionMatrix();
    const toPxX = (ndcX: number) => (ndcX * 0.5 + 0.5) * size.width;
    const toPxY = (ndcY: number) => (-ndcY * 0.5 + 0.5) * size.height;
    const pts = SCREEN_CORNERS_LOCAL.map((c) => c.clone().project(tmpCam));
    const x0 = Math.min(toPxX(pts[0].x), toPxX(pts[2].x));
    const x1 = Math.max(toPxX(pts[1].x), toPxX(pts[3].x));
    const y0 = Math.min(toPxY(pts[0].y), toPxY(pts[1].y));
    const y1 = Math.max(toPxY(pts[2].y), toPxY(pts[3].y));
    return {
      width: Math.max(240, Math.round(x1 - x0)),
      height: Math.max(160, Math.round(y1 - y0)),
    };
  }, [size.width, size.height]);
  const lastEmitRef = React.useRef({
    left: -1,
    top: -1,
    width: -1,
    height: -1,
    blend: -1,
    visible: false,
    btnX: -1,
  });

  useFrame((state, rawDelta) => {
    const frameStart = performance.now();
    // Keep damping tied to elapsed time when a slow frame misses several refreshes.
    const delta = Math.min(rawDelta, 0.3);
    const alpha = 1 - Math.exp(-7.5 * delta);
    const btnAlpha = 1 - Math.exp(-26.0 * delta);
    const aspect = size.width / Math.max(1, size.height);

    const targetPose = evaluateStagePose(
      sceneState.scrollProgress,
      sceneState.manualExplode,
      aspect
    );

    const d = damped.current;
    const parallaxScale =
      (1 - Math.min(1, sceneState.scrollProgress * 1.1) * 0.35) *
      (1 - targetPose.interactiveBlend);
    const targetYaw = targetPose.termYaw + sceneState.pointerX * 0.09 * parallaxScale;
    const targetPitch = targetPose.termPitch - sceneState.pointerY * 0.05 * parallaxScale;

    d.camX += (targetPose.camPos[0] - d.camX) * alpha;
    d.camY += (targetPose.camPos[1] - d.camY) * alpha;
    d.camZ += (targetPose.camPos[2] - d.camZ) * alpha;
    d.lookX += (targetPose.lookAt[0] - d.lookX) * alpha;
    d.lookY += (targetPose.lookAt[1] - d.lookY) * alpha;
    d.lookZ += (targetPose.lookAt[2] - d.lookZ) * alpha;
    d.termX += (targetPose.termPos[0] - d.termX) * alpha;
    d.termY += (targetPose.termPos[1] - d.termY) * alpha;
    d.termZ += (targetPose.termPos[2] - d.termZ) * alpha;
    d.yaw += (targetYaw - d.yaw) * alpha;
    d.pitch += (targetPitch - d.pitch) * alpha;
    d.explode += (targetPose.explode - d.explode) * alpha;
    d.activation += (sceneState.activation - d.activation) * alpha;
    d.interactiveBlend += (targetPose.interactiveBlend - d.interactiveBlend) * alpha;

    camera.position.set(d.camX, d.camY, d.camZ);
    lookTargetVec.set(d.lookX, d.lookY, d.lookZ);
    camera.lookAt(lookTargetVec);
    camera.updateMatrixWorld();

    if (groupRef.current) {
      groupRef.current.position.set(d.termX, d.termY, d.termZ);
      groupRef.current.rotation.set(d.pitch, d.yaw, 0);
    }

    nodeMap.forEach(({ obj, baseZ }, name) => {
      const offset = EXPLODE_Z_OFFSETS[name] ?? 0;
      obj.position.z = baseZ + offset * d.explode;
    });

    if (bakedCursorObj) {
      bakedCursorObj.visible = d.interactiveBlend < 0.35;
    }

    // Physical keycaps: hover/press depth displacement, copper emissive, & engraved icon illumination
    let btnResidual = 0;
    const isPoweredOff = sceneState.monitorPower === "off";
    const isRunning =
      sceneState.playbackState === "typing" || sceneState.playbackState === "output";

    keycaps.forEach((kc) => {
      const isPressed = sceneState.pressedButton === kc.id;
      const isHovered = sceneState.hoveredButton === kc.id;
      const targetDepth = isPressed ? -0.009 : isHovered ? -0.0022 : 0.0;
      d.btnDepth[kc.id] += (targetDepth - d.btnDepth[kc.id]) * btnAlpha;
      btnResidual += Math.abs(targetDepth - d.btnDepth[kc.id]);
      kc.obj.position.z = kc.baseZ + d.btnDepth[kc.id];

      if (kc.id === "playPause") {
        const wantedTex = isRunning
          ? iconResources.textures.pause
          : iconResources.textures.play;
        if (kc.iconMat.map !== wantedTex) {
          kc.iconMat.map = wantedTex;
          kc.iconMat.needsUpdate = true;
        }
      }

      if (kc.capMat) {
        if (isPressed) {
          kc.capMat.emissive.setHex(0xff5a1f);
          kc.capMat.emissiveIntensity = 0.44;
        } else if (isHovered) {
          kc.capMat.emissive.setHex(0xff8b42);
          kc.capMat.emissiveIntensity = 0.24;
        } else if (kc.id === "power" && isPoweredOff) {
          kc.capMat.emissive.setHex(0xff5a1f);
          kc.capMat.emissiveIntensity = 0.1;
        } else {
          kc.capMat.emissive.setHex(0x000000);
          kc.capMat.emissiveIntensity = 0.0;
        }
      }

      if (isPoweredOff && kc.id !== "power") {
        kc.iconMat.color.setHex(0x6e6e78);
        kc.iconMat.opacity = isHovered ? 0.55 : 0.34;
      } else if (isPressed) {
        kc.iconMat.color.setHex(0xff8b42);
        kc.iconMat.opacity = 1.0;
      } else if (isHovered) {
        kc.iconMat.color.setHex(0xfff3e8);
        kc.iconMat.opacity = 1.0;
      } else if (kc.id === "playPause" && isRunning) {
        kc.iconMat.color.setHex(0xff5a1f);
        kc.iconMat.opacity = 0.96;
      } else if (kc.id === "power" && isPoweredOff) {
        kc.iconMat.color.setHex(0xff8b42);
        kc.iconMat.opacity = 0.92;
      } else {
        kc.iconMat.color.setHex(0xeaeaea);
        kc.iconMat.opacity = 0.86;
      }
    });

    // Spine ember glow
    const spineBoost = 2.6 + d.activation * 1.6 + d.explode * 0.8;
    emberSpineMaterials.forEach((m) => {
      m.emissiveIntensity = spineBoost;
    });

    // 6-State Status_LED_Bar feedback
    let ledHex = 0xff8b42;
    let ledIntensity = 2.2;
    if (isPoweredOff) {
      ledHex = 0x646873;
      ledIntensity = 0.45;
    } else if (d.interactiveBlend > 0.25) {
      if (sceneState.playbackState === "typing") {
        ledHex = 0xff5a1f;
        ledIntensity = 4.4;
      } else if (sceneState.playbackState === "output") {
        ledHex = 0xff7832;
        ledIntensity = 3.8;
      } else if (sceneState.playbackState === "paused") {
        ledHex = 0xb86b35;
        ledIntensity = 1.5;
      } else if (sceneState.playbackState === "completed") {
        ledHex = 0x34d399;
        ledIntensity = 3.0;
      } else {
        ledHex = 0xff8b42;
        ledIntensity = 2.2;
      }
    } else {
      ledIntensity = 2.6 + d.activation * 1.4;
    }
    statusLedMaterials.forEach((m) => {
      m.color.setHex(ledHex);
      m.emissive.setHex(ledHex);
      m.emissiveIntensity = ledIntensity;
    });

    // Restrained copper rail warmth during active playback
    const activePlaybackFactor =
      !isPoweredOff && d.interactiveBlend > 0.35 && isRunning
        ? 1.0
        : !isPoweredOff &&
            d.interactiveBlend > 0.35 &&
            sceneState.playbackState === "completed"
          ? 0.45
          : 0.0;
    copperRailMaterials.forEach((m) => {
      if (activePlaybackFactor > 0) {
        m.emissive.setHex(0xff5a1f);
        m.emissiveIntensity = 0.06 * activePlaybackFactor;
      } else {
        m.emissive.setHex(0x000000);
        m.emissiveIntensity = 0.0;
      }
    });

    // Dim display surface emissive when powered off
    displaySurfaceMaterials.forEach((m) => {
      if (isPoweredOff) {
        m.emissive.setHex(0x000000);
        m.emissiveIntensity = 0.0;
      } else if (d.interactiveBlend > 0.25) {
        m.emissive.setHex(0x161210);
        m.emissiveIntensity = 0.08 * d.interactiveBlend;
      } else {
        m.emissive.setHex(0x000000);
        m.emissiveIntensity = 0.0;
      }
    });

    layerMaterials.forEach((mats, idx) => {
      const isSelected = sceneState.activeLayer === idx;
      mats.forEach((m) => {
        if (isSelected) {
          m.emissive.setHex(0xff5a1f);
          m.emissiveIntensity = 0.55;
        } else {
          m.emissive.setHex(0x000000);
          m.emissiveIntensity = 0.0;
        }
      });
    });

    // Project Display_Surface + Chassis + all 4 physical keycaps to CSS pixels
    if (groupRef.current) {
      groupRef.current.updateMatrixWorld(true);
      const matrixWorld = groupRef.current.matrixWorld;
      for (let i = 0; i < 4; i++) {
        projScratch[i]
          .copy(SCREEN_CORNERS_LOCAL[i])
          .applyMatrix4(matrixWorld)
          .project(camera);
      }
      projScratch[4].copy(CHASSIS_LEFT_LOCAL).applyMatrix4(matrixWorld).project(camera);
      projScratch[5].copy(CHASSIS_RIGHT_LOCAL).applyMatrix4(matrixWorld).project(camera);

      const toPxX = (ndcX: number) => (ndcX * 0.5 + 0.5) * size.width;
      const toPxY = (ndcY: number) => (-ndcY * 0.5 + 0.5) * size.height;

      const x0 = Math.min(toPxX(projScratch[0].x), toPxX(projScratch[2].x));
      const x1 = Math.max(toPxX(projScratch[1].x), toPxX(projScratch[3].x));
      const y0 = Math.min(toPxY(projScratch[0].y), toPxY(projScratch[1].y));
      const y1 = Math.max(toPxY(projScratch[2].y), toPxY(projScratch[3].y));

      const left = Math.round(x0 * 10) / 10;
      const top = Math.round(y0 * 10) / 10;
      const width = Math.round(Math.max(0, x1 - x0) * 10) / 10;
      const height = Math.round(Math.max(0, y1 - y0) * 10) / 10;
      const monLeft = toPxX(projScratch[4].x);
      const monRight = toPxX(projScratch[5].x);
      const monitorWidthRatio =
        Math.round(
          (Math.max(0, monRight - monLeft) / Math.max(1, size.width)) * 1000
        ) / 1000;
      const visible = d.interactiveBlend > 0.04 && width > 80 && height > 60;

      const buttons: Record<PhysicalButtonId, ButtonRect> = {
        power: { left: 0, top: 0, width: 0, height: 0 },
        prev: { left: 0, top: 0, width: 0, height: 0 },
        next: { left: 0, top: 0, width: 0, height: 0 },
        playPause: { left: 0, top: 0, width: 0, height: 0 },
      };

      keycaps.forEach((kc, idx) => {
        const pTL = projScratch[6 + idx * 2];
        const pBR = projScratch[7 + idx * 2];
        // Project from resting Z so hover/press displacement never jitters DOM hit targets
        const restZLocal = 0.5 + (kc.baseZ - kc.obj.position.z) / Math.max(0.001, kc.obj.scale.z);
        pTL.set(-0.5, 0.5, restZLocal).applyMatrix4(kc.obj.matrixWorld).project(camera);
        pBR.set(0.5, -0.5, restZLocal).applyMatrix4(kc.obj.matrixWorld).project(camera);
        const bx0 = Math.min(toPxX(pTL.x), toPxX(pBR.x));
        const bx1 = Math.max(toPxX(pTL.x), toPxX(pBR.x));
        const by0 = Math.min(toPxY(pTL.y), toPxY(pBR.y));
        const by1 = Math.max(toPxY(pTL.y), toPxY(pBR.y));
        buttons[kc.id] = {
          left: Math.round(bx0),
          top: Math.round(by0),
          width: Math.round(Math.max(0, bx1 - bx0)),
          height: Math.round(Math.max(0, by1 - by0)),
        };
      });

      const prev = lastEmitRef.current;
      const btnX = buttons.power.left;
      if (
        Math.abs(left - prev.left) > 0.25 ||
        Math.abs(top - prev.top) > 0.25 ||
        Math.abs(width - prev.width) > 0.25 ||
        Math.abs(height - prev.height) > 0.25 ||
        Math.abs(d.interactiveBlend - prev.blend) > 0.005 ||
        Math.abs(btnX - prev.btnX) > 0.25 ||
        visible !== prev.visible
      ) {
        lastEmitRef.current = {
          left,
          top,
          width,
          height,
          blend: d.interactiveBlend,
          visible,
          btnX,
        };
        emitScreenRect({
          left,
          top,
          width,
          height,
          plateauWidth: plateauSize.width,
          plateauHeight: plateauSize.height,
          visible,
          interactiveBlend: Math.round(d.interactiveBlend * 1000) / 1000,
          monitorWidthRatio,
          buttons,
        });
      }
    }

    const residual =
      Math.abs(targetPose.camPos[0] - d.camX) +
      Math.abs(targetPose.camPos[1] - d.camY) +
      Math.abs(targetPose.camPos[2] - d.camZ) +
      Math.abs(targetPose.lookAt[0] - d.lookX) +
      Math.abs(targetPose.lookAt[1] - d.lookY) +
      Math.abs(targetPose.lookAt[2] - d.lookZ) +
      Math.abs(targetPose.termPos[0] - d.termX) +
      Math.abs(targetPose.termPos[1] - d.termY) +
      Math.abs(targetPose.termPos[2] - d.termZ) +
      Math.abs(targetYaw - d.yaw) +
      Math.abs(targetPitch - d.pitch) +
      Math.abs(targetPose.explode - d.explode) +
      Math.abs(sceneState.activation - d.activation) +
      Math.abs(targetPose.interactiveBlend - d.interactiveBlend) +
      btnResidual;

    if ((residual > 0.001 || btnResidual > 0.0001) && sceneState.isVisible) {
      state.invalidate();
    }

    const telem = initTelemetry();
    telem.renderedFrames += 1;
    if (gl.info.render.calls > 2) {
      telem.rendererInfo = {
        triangles: gl.info.render.triangles,
        calls: gl.info.render.calls,
        geometries: gl.info.memory.geometries,
        textures: gl.info.memory.textures,
        programs: gl.info.programs?.length ?? 0,
      };
    }
    const dtMs = performance.now() - frameStart;
    telem.frameTimesMs.push(Number(dtMs.toFixed(2)));
    if (telem.frameTimesMs.length > 180) telem.frameTimesMs.shift();

    if (!firstFrameSent.current) {
      firstFrameSent.current = true;
      sceneState.firstFrameRendered = true;
      onFirstFrame?.();
    }
  });

  return (
    <group ref={groupRef}>
      <primitive object={clonedScene} />
    </group>
  );
}
