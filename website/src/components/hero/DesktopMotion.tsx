import type { RefObject } from "react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useGSAP } from "@gsap/react";
import { notifySceneUpdate, sceneState } from "@/lib/motionConfig";

gsap.registerPlugin(ScrollTrigger, useGSAP);

interface DesktopMotionProps {
  containerRef: RefObject<HTMLDivElement | null>;
  trackRef: RefObject<HTMLDivElement | null>;
  isDialogOpen: RefObject<boolean>;
  onResetExplode: () => void;
  pauseIfRunning: () => void;
}

export default function DesktopMotion({
  containerRef,
  trackRef,
  isDialogOpen,
  onResetExplode,
  pauseIfRunning,
}: DesktopMotionProps) {
  useGSAP(() => {
    const track = trackRef.current;
    if (!track) return;

    // Brief, interruptible Scene 02 activation beat
    const actTween = gsap.to(sceneState, {
      activation: 1,
      duration: 1.05,
      delay: 0.2,
      ease: "power2.out",
      onUpdate: notifySceneUpdate,
    });

    const progress = { value: 0 };
    const updatePose = () => {
      const p = progress.value;
      sceneState.scrollProgress = p;
      if (p < 0.11) sceneState.activeScene = 1;
      else if (p < 0.22) sceneState.activeScene = 3;
      else if (p < 0.36) sceneState.activeScene = 4;
      else if (p < 0.60) sceneState.activeScene = 5;
      else if (p < 0.75) sceneState.activeScene = 6;
      else if (p < 0.91) sceneState.activeScene = 7;
      else sceneState.activeScene = 8;

      if (p < 0.38 || p > 0.60) {
        if (sceneState.manualExplode !== null) {
          sceneState.manualExplode = null;
          onResetExplode();
        }
        sceneState.activeLayer = -1;
      }
      notifySceneUpdate();
    };

    const approach = gsap.to(progress, { value: 1, ease: "none", onUpdate: updatePose });
    const st = ScrollTrigger.create({
      trigger: track,
      start: "top top",
      end: "bottom bottom",
      animation: approach,
      scrub: 0.24,
      onUpdate: (self) => {
        if (actTween.isActive() && self.progress > 0.02) actTween.progress(1).kill();
        if ((self.progress < 0.71 || self.progress > 0.93) &&
            !isDialogOpen.current) {
          pauseIfRunning();
        }
      },
    });

    const onPointerMove = (e: PointerEvent) => {
      if (e.pointerType !== "mouse" || !sceneState.isVisible || sceneState.interactiveBlend >= 0.999) return;
      sceneState.pointerX = (e.clientX / window.innerWidth) * 2 - 1;
      sceneState.pointerY = (e.clientY / window.innerHeight) * 2 - 1;
      notifySceneUpdate();
    };

    window.addEventListener("pointermove", onPointerMove, { passive: true });
    return () => {
      actTween.kill();
      st.kill();
      approach.kill();
      window.removeEventListener("pointermove", onPointerMove);
    };
  }, { scope: containerRef });
  return null;
}
