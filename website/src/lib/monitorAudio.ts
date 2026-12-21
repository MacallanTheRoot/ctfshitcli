/**
 * Optional, opt-in Web Audio API synthesizer for subtle tactile monitor feedback.
 * Default muted; never creates an AudioContext until explicitly enabled by user action.
 */
class MonitorAudioEngine {
  private ctx: AudioContext | null = null;
  private enabled = false;
  private lastTickMs = 0;

  isEnabled(): boolean {
    return this.enabled;
  }

  setEnabled(next: boolean): void {
    this.enabled = next;
    if (!next) {
      this.dispose();
    } else {
      this.ensureContext();
    }
  }

  private ensureContext(): AudioContext | null {
    if (!this.enabled || typeof window === "undefined") return null;
    const AudioCtx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext })
        .webkitAudioContext;
    if (!AudioCtx) return null;
    if (!this.ctx) {
      try {
        this.ctx = new AudioCtx();
      } catch {
        return null;
      }
    }
    if (this.ctx.state === "suspended") {
      this.ctx.resume().catch(() => {});
    }
    return this.ctx;
  }

  private playTone(
    freqStart: number,
    freqEnd: number,
    durationSec: number,
    peakGain: number,
    type: OscillatorType = "triangle"
  ): void {
    const ctx = this.ensureContext();
    if (!ctx) return;
    try {
      const now = ctx.currentTime;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freqStart, now);
      if (freqEnd !== freqStart) {
        osc.frequency.exponentialRampToValueAtTime(
          Math.max(40, freqEnd),
          now + durationSec
        );
      }
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.linearRampToValueAtTime(Math.min(0.055, peakGain), now + 0.004);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + durationSec);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.onended = () => {
        try {
          osc.disconnect();
          gain.disconnect();
        } catch {
          // ignore
        }
      };
      osc.start(now);
      osc.stop(now + durationSec + 0.005);
    } catch {
      // ignore unavailable audio hardware
    }
  }

  playButtonClick(): void {
    if (!this.enabled) return;
    this.playTone(320, 140, 0.024, 0.04, "triangle");
  }

  playKeyTick(): void {
    if (!this.enabled) return;
    const now = performance.now();
    if (now - this.lastTickMs < 95) return;
    this.lastTickMs = now;
    this.playTone(620, 440, 0.014, 0.018, "sine");
  }

  playPowerOn(): void {
    if (!this.enabled) return;
    this.playTone(170, 440, 0.12, 0.04, "sine");
  }

  playPowerOff(): void {
    if (!this.enabled) return;
    this.playTone(340, 120, 0.11, 0.035, "sine");
  }

  playComplete(): void {
    if (!this.enabled) return;
    this.playTone(520, 660, 0.09, 0.03, "sine");
  }

  dispose(): void {
    if (this.ctx) {
      const target = this.ctx;
      this.ctx = null;
      target.close().catch(() => {});
    }
  }
}

export const monitorAudio = new MonitorAudioEngine();
