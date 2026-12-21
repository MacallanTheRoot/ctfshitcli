import * as React from "react";
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  Power,
  RotateCcw,
  Volume2,
  VolumeX,
} from "lucide-react";
import { COPY, type Locale } from "@/data/i18n";
import { TERMINAL_DEMOS } from "@/data/terminalDemos";
import { cn } from "@/lib/utils";
import {
  useTerminalPlayback,
  type TerminalPlaybackController,
} from "@/lib/useTerminalPlayback";

interface InteractiveTerminalProps {
  locale: Locale;
  playback?: TerminalPlaybackController;
  variant?: "monitor" | "framed" | "expanded";
  onExpand?: () => void;
  onCollapse?: () => void;
  expandButtonRef?: React.RefObject<HTMLButtonElement | null>;
  collapseButtonRef?: React.RefObject<HTMLButtonElement | null>;
  muteLiveRegion?: boolean;
}

function renderSyntaxLine(text: string): React.ReactNode {
  if (!text) return " ";
  const jsonMatch = text.match(/^(\s*)"([^"]+)"(\s*:\s*)(.+)$/);
  if (jsonMatch) {
    const [, indent, key, sep, rawVal] = jsonMatch;
    const hasTrailingComma = rawVal.endsWith(",");
    const val = hasTrailingComma ? rawVal.slice(0, -1) : rawVal;
    const isOkVal = val.includes('"ok"') || val.includes("PASS");
    const isNum = /^\d+$/.test(val.trim());
    return (
      <>
        {indent}
        <span className="text-[#93C5FD]">&quot;{key}&quot;</span>
        <span className="text-[#8E8E98]">{sep}</span>
        <span
          className={
            isOkVal
              ? "text-[#34D399]"
              : isNum
                ? "text-[#FF8B42]"
                : "text-[#EAEAEA]"
          }
        >
          {val}
        </span>
        {hasTrailingComma && <span className="text-[#8E8E98]">,</span>}
      </>
    );
  }
  return text;
}

function TerminalOutput({
  locale,
  playback: pb,
  monitor: isMonitor,
  statusText,
}: { locale: Locale; playback: TerminalPlaybackController; monitor: boolean; statusText: string }) {
  const t = COPY[locale];
  const { typedChars, visibleLines } = React.useSyncExternalStore(
    pb.progress.subscribe, pb.progress.getSnapshot, pb.progress.getServerSnapshot
  );
  const isOff = pb.powerState === "off";
  const isIdle = !isOff && (pb.playbackState === "idle" || pb.playbackState === "reset");
  const isCompleted = !isOff && pb.playbackState === "completed";
  const displayedCommand = isIdle ? pb.activeDemo.command : pb.activeDemo.command.slice(0, typedChars);
  const formattedLines = React.useMemo(() => pb.activeDemo.lines.map(renderSyntaxLine), [pb.activeDemo]);
  return (
    <div>
      {/* Command line prompt */}
      <div
        className={cn(
          "font-mono text-[#EAEAEA] border-b border-[rgba(234,234,234,0.08)] flex items-center justify-between gap-3",
          isMonitor
            ? "text-[13px] xl:text-[15px] pb-2.5 mb-4"
            : "text-sm pb-3 mb-4"
        )}
      >
        <div className="min-w-0 wrap-anywhere">
          <span className="text-[#FF5A1F] mr-2 select-none">❯</span>
          <span>{displayedCommand}</span>
          {!isOff &&
            (isIdle ||
              pb.playbackState === "typing" ||
              pb.playbackState === "paused") && (
              <span className="terminal-cursor ml-1.5" aria-hidden="true" />
            )}
        </div>
        <span
          className={cn(
            "font-mono shrink-0 tabular-nums",
            isMonitor ? "text-[11px]" : "text-[11px]",
            isCompleted ? "text-[#34D399]" : "text-[#8E8E98]"
          )}
        >
          {isCompleted
            ? `${t.workbench.exitCodeLabel} ${pb.activeDemo.exitCode}`
            : statusText}
        </span>
      </div>

      {pb.copyFailed && <p className="text-xs text-[#FF8B42] mb-3">{t.workbench.copyFailed}</p>}

      {/* Idle preview (single Play CTA in toolbar above) vs live output */}
      {isIdle ? (
        <div className="py-4 px-1 flex flex-col gap-2">
          <p
            className={cn(
              "font-mono text-[#A1A1AA] leading-relaxed",
              isMonitor ? "text-[12.5px] xl:text-[13.5px]" : "text-sm"
            )}
          >
            {t.workbench.readyHint}
          </p>
          <p className="font-mono text-[11px] text-[#8E8E98]">
            {pb.activeDemo.label[locale]} · {pb.activeDemo.lines.length} {t.workbench.linesLabel} ·{" "}
            {t.workbench.exitCodeLabel} {pb.activeDemo.exitCode}
          </p>
        </div>
      ) : (
        <>
          <p className="text-[11px] text-[#A1A1AA] mb-2">{t.workbench.excerpt}</p>
          <pre
            lang={["organize", "help", "writeups"].includes(pb.activeDemo.id) ? "en" : undefined}
            className={cn(
              "font-mono whitespace-pre-wrap wrap-anywhere m-0 select-text leading-relaxed",
              isMonitor ? "text-[12px] xl:text-[14px]" : "text-[13px] md:text-[14px]"
            )}
          >
            {formattedLines.slice(0, visibleLines).map((line, i) => (
              <span key={i}>{i > 0 && "\n"}{line}</span>
            ))}
          </pre>
        </>
      )}
    </div>
  );
}

function StandaloneInteractiveTerminal(
  props: Omit<InteractiveTerminalProps, "playback">
) {
  const playback = useTerminalPlayback(props.locale);
  return <InteractiveTerminalView {...props} playback={playback} />;
}

export function InteractiveTerminal(props: InteractiveTerminalProps) {
  if (props.playback) {
    return <InteractiveTerminalView {...props} playback={props.playback} />;
  }
  return <StandaloneInteractiveTerminal {...props} />;
}

function InteractiveTerminalView({
  locale,
  playback: pb,
  variant = "framed",
  onExpand,
  onCollapse,
  expandButtonRef,
  collapseButtonRef,
  muteLiveRegion = false,
}: Omit<InteractiveTerminalProps, "playback"> & {
  playback: TerminalPlaybackController;
}) {
  const t = COPY[locale];
  const demos = TERMINAL_DEMOS[locale];
  const panelId = React.useId();
  const tabRefs = React.useRef<(HTMLButtonElement | null)[]>([]);

  const isOff = pb.powerState === "off";
  const isWaking = pb.powerState === "waking";
  const isRunning =
    !isOff && (pb.playbackState === "typing" || pb.playbackState === "output");
  const isPaused = !isOff && pb.playbackState === "paused";
  const isCompleted = !isOff && pb.playbackState === "completed";
  const primaryAction = isRunning ? "pause" : isPaused ? "resume" : isCompleted ? "replay" : "play";

  const statusText = isOff
    ? t.workbench.statusOff
    : pb.playbackState === "typing"
      ? t.workbench.statusTyping
      : pb.playbackState === "output"
        ? t.workbench.statusOutput
        : pb.playbackState === "paused"
          ? t.workbench.statusPaused
          : pb.playbackState === "completed"
            ? t.workbench.statusCompleted
            : t.workbench.statusIdle;

  const handleTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    if (isOff) return;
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
    pb.selectCategory(next);
    tabRefs.current[next]?.focus();
  };

  const isMonitor = variant === "monitor";
  const isFramed = variant === "framed";
  const isExpanded = variant === "expanded";

  const ledColorClass = isOff
    ? "bg-[#646873]"
    : pb.playbackState === "typing"
      ? "bg-[#FF5A1F]"
      : pb.playbackState === "output"
        ? "bg-[#FF7832]"
        : pb.playbackState === "paused"
          ? "bg-[#B86B35]"
          : pb.playbackState === "completed"
            ? "bg-[#34D399]"
            : "bg-[#FF8B42]";

  const innerSurface = (
    <div
      data-playback-state={pb.playbackState}
      data-monitor-power={pb.powerState}
      className={cn(
        "relative flex flex-col bg-[#09090B] text-[#EAEAEA]",
        isMonitor
          ? "h-full w-full overflow-hidden"
          : "border border-[rgba(234,234,234,0.12)]",
        isExpanded && "h-full"
      )}
      style={
        isMonitor ? { boxShadow: "inset 0 0 22px rgba(0,0,0,0.78)" } : undefined
      }
    >
      {/* Top toolbar */}
      <div inert={isOff || undefined}
        className={cn(
          "border-b border-[rgba(234,234,234,0.10)] bg-[#141414] flex items-center justify-between gap-2 shrink-0",
          isMonitor ? "px-3.5 py-2 flex-nowrap" : "px-4 py-2.5 flex-wrap"
        )}
      >
        <div className="flex items-center gap-2 min-w-0">
          <span
            className={cn(
              "size-2 inline-block shrink-0 transition-colors",
              ledColorClass
            )}
            aria-hidden="true"
          />
          <span
            className={cn(
              "font-mono",
              isMonitor
                ? "text-[11px] text-[#A1A1AA] truncate"
                : "text-xs text-[#A1A1AA] leading-snug"
            )}
          >
            {t.workbench.badge}
          </span>
          <span
            className={cn(
              "font-mono px-1.5 py-0.5 border rounded-[2px] shrink-0",
              isMonitor ? "text-[10px]" : "text-[10px]",
              isOff
                ? "border-[rgba(234,234,234,0.14)] text-[#8E8E98]"
                : isRunning
                  ? "border-[#FF5A1F] text-[#FF8B42] bg-[rgba(255,90,31,0.12)]"
                  : isCompleted
                    ? "border-[#34D399]/50 text-[#34D399] bg-[rgba(52,211,153,0.08)]"
                    : "border-[rgba(234,234,234,0.14)] text-[#8E8E98]"
            )}
          >
            {statusText}
          </span>
        </div>

        <div
          className={cn(
            "flex items-center gap-1.5",
            isMonitor ? "flex-nowrap shrink-0" : "flex-wrap"
          )}
        >
          <button
            type="button"
            data-term-action={primaryAction}
            disabled={isOff}
            onClick={pb.togglePlayPause}
            className={cn(
              "font-mono font-semibold inline-flex items-center gap-1.5 rounded-[2px] cursor-pointer transition-colors disabled:opacity-40 disabled:cursor-not-allowed",
              isMonitor ? "min-h-8 px-2.5 text-xs" : "min-h-9 px-3 text-xs",
              isRunning || isCompleted
                ? "border border-[#FF5A1F]/60 bg-[#191919] text-[#FF8B42] hover:border-[#FF8B42]"
                : "bg-[#FF5A1F] hover:bg-[#FF8B42] text-[#0C0C0C]"
            )}
          >
            {isRunning ? <Pause className="size-3.5" aria-hidden="true" /> : <Play className="size-3.5" aria-hidden="true" />}
            {t.workbench[primaryAction]}
          </button>

          <button
            type="button"
            data-term-action="reset"
            disabled={isOff}
            onClick={pb.reset}
            aria-label={t.workbench.reset}
            className={cn(
              "font-mono border border-[rgba(234,234,234,0.14)] bg-[#191919] text-[#A1A1AA] hover:text-[#EAEAEA] inline-flex items-center gap-1 rounded-[2px] cursor-pointer transition-colors disabled:opacity-40 disabled:cursor-not-allowed",
              isMonitor ? "min-h-8 px-2.5 text-xs" : "min-h-9 px-2.5 text-xs"
            )}
          >
            <RotateCcw className="size-3.5" aria-hidden="true" />
            <span className={isMonitor ? "hidden xl:inline" : "hidden sm:inline"}>
              {t.workbench.reset}
            </span>
          </button>

          <button
            type="button"
            data-term-action="copy"
            disabled={isOff}
            onClick={pb.copyCommand}
            aria-label={pb.copied ? t.workbench.copied : t.workbench.copy}
            className={cn(
              "font-mono border border-[rgba(234,234,234,0.14)] bg-[#191919] text-[#EAEAEA] hover:border-[rgba(255,90,31,0.45)] inline-flex items-center gap-1 rounded-[2px] cursor-pointer transition-colors disabled:opacity-40 disabled:cursor-not-allowed",
              isMonitor ? "min-h-8 px-2.5 text-xs" : "min-h-9 px-2.5 text-xs"
            )}
          >
            {pb.copied ? (
              <>
                <Check className="size-3.5 text-[#34D399]" aria-hidden="true" />
                <span className="text-[#34D399]">{t.workbench.copied}</span>
              </>
            ) : (
              <>
                <Copy className="size-3.5 text-[#A1A1AA]" aria-hidden="true" />
                <span className={isMonitor ? "hidden xl:inline" : "hidden sm:inline"}>
                  {t.workbench.copy}
                </span>
              </>
            )}
          </button>

          <button
            type="button"
            data-term-action="sound"
            aria-pressed={pb.soundEnabled}
            aria-label={pb.soundEnabled ? t.workbench.soundOn : t.workbench.soundOff}
            onClick={pb.toggleSound}
            className={cn(
              "font-mono border inline-flex items-center gap-1 rounded-[2px] cursor-pointer transition-colors",
              isMonitor ? "min-h-8 px-2.5 text-xs" : "min-h-9 px-2.5 text-xs",
              pb.soundEnabled
                ? "border-[rgba(255,90,31,0.5)] bg-[rgba(255,90,31,0.12)] text-[#FF8B42]"
                : "border-[rgba(234,234,234,0.14)] bg-[#191919] text-[#A1A1AA] hover:text-[#EAEAEA]"
            )}
          >
            {pb.soundEnabled ? (
              <Volume2 className="size-3.5" aria-hidden="true" />
            ) : (
              <VolumeX className="size-3.5" aria-hidden="true" />
            )}
            <span className="hidden 2xl:inline">
              {pb.soundEnabled ? t.workbench.soundOn : t.workbench.soundOff}
            </span>
          </button>

          {onExpand && (
            <button
              ref={expandButtonRef}
              type="button"
              data-term-action="expand"
              disabled={isOff}
              onClick={onExpand}
              aria-label={t.workbench.expand}
              className={cn(
                "font-mono border border-[rgba(234,234,234,0.14)] bg-[#191919] text-[#A1A1AA] hover:text-[#EAEAEA] hover:border-[rgba(255,90,31,0.45)] inline-flex items-center gap-1 rounded-[2px] cursor-pointer transition-colors disabled:opacity-40 disabled:cursor-not-allowed",
                isMonitor ? "min-h-8 px-2.5 text-xs" : "min-h-9 px-2.5 text-xs"
              )}
            >
              <Maximize2 className="size-3.5" aria-hidden="true" />
              <span className={isMonitor ? "hidden xl:inline" : "hidden sm:inline"}>
                {t.workbench.expand}
              </span>
            </button>
          )}

          {onCollapse && (
            <button
              ref={collapseButtonRef}
              type="button"
              data-term-action="collapse"
              onClick={onCollapse}
              className="min-h-9 px-3 font-mono text-xs border border-[rgba(234,234,234,0.18)] bg-[#191919] text-[#EAEAEA] hover:border-[#FF5A1F] inline-flex items-center gap-1.5 rounded-[2px] cursor-pointer transition-colors"
            >
              <Minimize2 className="size-3.5 text-[#FF8B42]" aria-hidden="true" />
              {t.workbench.collapse}
            </button>
          )}
        </div>
      </div>

      {/* The narrow terminal uses a native picker so every workflow is visible. */}
      {!isMonitor && (
        <label className="md:hidden flex items-center gap-3 px-3 py-2 border-b border-white/10 text-xs text-[#A1A1AA]">
          {locale === "tr" ? "Örnek" : "Workflow"}
          <select
            className="min-w-0 flex-1 min-h-10 bg-[#141414] px-2 text-sm text-[#EAEAEA] border border-white/15"
            value={pb.activeIndex}
            disabled={isOff}
            onChange={(event) => pb.selectCategory(Number(event.currentTarget.value))}
          >
            {demos.map((demo, index) => <option key={demo.id} value={index}>{demo.label[locale]}</option>)}
          </select>
        </label>
      )}

      {/* Workflow rail and selectable output */}
      <div
        inert={isOff || undefined}
        className={cn(
          "relative flex-1 min-h-0 grid transition-opacity duration-200",
          isOff && "opacity-15 pointer-events-none select-none",
          isMonitor
            ? "grid-cols-[minmax(146px,25%)_minmax(0,1fr)]"
            : "grid-cols-1 md:grid-cols-[minmax(166px,24%)_minmax(0,1fr)]"
        )}
      >
        <div
          role="tablist"
          aria-label={t.workbench.headline}
          aria-orientation="vertical"
          className={cn(
            "border-[rgba(234,234,234,0.10)] bg-[#141414]/70 flex-col divide-y divide-[rgba(234,234,234,0.10)] border-r overflow-y-auto",
            isMonitor
              ? "flex"
              : "hidden md:flex"
          )}
        >
          {demos.map((demo, idx) => {
            const selected = idx === pb.activeIndex;
            return (
              <button
                key={demo.id}
                ref={(el) => {
                  tabRefs.current[idx] = el;
                }}
                type="button"
                role="tab"
                disabled={isOff}
                id={`${panelId}-${demo.id}`}
                aria-selected={selected}
                aria-controls={panelId}
                tabIndex={selected && !isOff ? 0 : -1}
                onClick={() => pb.selectCategory(idx)}
                onKeyDown={(e) => handleTabKeyDown(e, idx)}
                className={cn(
                  "text-left transition-colors cursor-pointer shrink-0",
                  isMonitor ? "px-3 py-2" : "px-4 py-3",
                  selected
                    ? "bg-[rgba(255,90,31,0.14)] text-[#EAEAEA] border-l-2 border-l-[#FF5A1F]"
                    : "text-[#A1A1AA] hover:bg-[#191919] hover:text-[#EAEAEA]"
                )}
              >
                <div
                  className={cn(
                    "font-medium",
                    isMonitor ? "text-[13px] xl:text-sm" : "text-sm"
                  )}
                >
                  {demo.label[locale]}
                </div>
                <div
                  className={cn(
                    "font-mono text-[#8E8E98] mt-0.5",
                    isMonitor ? "text-[11px]" : "text-[11px]"
                  )}
                >
                  {demo.category[locale]}
                </div>
              </button>
            );
          })}
        </div>

        <div
          role="tabpanel"
          id={panelId}
          aria-labelledby={`${panelId}-${pb.activeDemo.id}`}
          tabIndex={isOff ? -1 : 0}
          className={cn(
            "bg-[#0C0C0C] flex flex-col justify-between min-w-0 overflow-y-auto",
            isMonitor ? "p-4 xl:p-6" : "p-4 md:p-6 min-h-[260px]"
          )}
        >
          <TerminalOutput locale={locale} playback={pb} monitor={isMonitor} statusText={statusText} />
        </div>
      </div>

      {/* Brief monitor wake illumination hairline */}
      {isWaking && (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-0 top-1/2 -translate-y-1/2 h-[2px] bg-gradient-to-r from-transparent via-[#FF8B42] to-transparent monitor-wake-line z-30"
        />
      )}

      {/* Standby power-off veil with accessible Power On restoration control */}
      {isOff && (
        <div
          data-monitor-standby="true"
          className="absolute inset-0 z-30 bg-[#09090B]/96 backdrop-blur-[2px] flex flex-col items-center justify-center p-6 text-center"
        >
          <span className="size-2.5 bg-[#646873] mb-3 inline-block" aria-hidden="true" />
          <p className="font-mono text-xs tracking-[0.08em] text-[#A1A1AA] mb-2">
            {t.workbench.standbyTitle}
          </p>
          <p className="text-xs text-[#8E8E98] max-w-[340px] mb-4">
            {t.workbench.standbyHint}
          </p>
          <button
            type="button"
            data-term-action="power-restore"
            onClick={pb.togglePower}
            className="min-h-10 px-4 font-mono text-xs font-semibold bg-[#FF5A1F] hover:bg-[#FF8B42] text-[#0C0C0C] inline-flex items-center gap-2 rounded-[2px] cursor-pointer transition-colors"
          >
            <Power className="size-3.5" aria-hidden="true" />
            {t.workbench.powerOnCta}
          </button>
          {onCollapse && (
            <button
              type="button"
              onClick={onCollapse}
              className="mt-3 min-h-9 px-3 text-xs text-[#FF8B42] underline underline-offset-4 cursor-pointer"
            >
              {t.workbench.collapse}
            </button>
          )}
        </div>
      )}

      {!muteLiveRegion && (
        <div className="sr-only" aria-live="polite">
          {pb.liveStatus}
        </div>
      )}
    </div>
  );

  if (isFramed) {
    return (
      <div className="border-2 border-[rgba(255,139,66,0.38)] bg-[#141414] p-2 sm:p-3 rounded-[2px]">
        {/* Mobile/Fallback Top Bezel Header */}
        <div className="flex items-center justify-between px-2 pb-2 mb-2 border-b border-[rgba(234,234,234,0.10)] font-mono text-[10px] text-[#8E8E98]">
          <span>CtfShitCli</span>
        </div>

        {innerSurface}

        {/* Mobile/Fallback Lower Hardware Bezel Control Strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 px-2 pt-2.5 mt-2 border-t border-[rgba(234,234,234,0.10)]">
          <div className="flex items-center gap-2">
            <span
              className={cn("inline-block w-8 h-1.5 rounded-[1px]", ledColorClass)}
              aria-hidden="true"
            />
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              data-bezel-button="power"
              aria-label={isOff ? t.workbench.btnPowerOn : t.workbench.btnPowerOff}
              aria-pressed={!isOff}
              onClick={pb.togglePower}
              className={cn(
                "min-h-11 min-w-11 px-2.5 border rounded-[2px] inline-flex items-center justify-center cursor-pointer transition-colors",
                isOff
                  ? "border-[#FF5A1F] bg-[rgba(255,90,31,0.16)] text-[#FF8B42]"
                  : "border-[rgba(234,234,234,0.16)] bg-[#191919] text-[#EAEAEA]"
              )}
            >
              <Power className="size-4" aria-hidden="true" />
            </button>
            <button
              type="button"
              data-bezel-button="prev"
              disabled={isOff}
              aria-label={t.workbench.btnPrev}
              onClick={pb.prevCategory}
              className="min-h-11 min-w-11 px-2.5 border border-[rgba(234,234,234,0.16)] bg-[#191919] text-[#EAEAEA] rounded-[2px] inline-flex items-center justify-center cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ChevronLeft className="size-4" aria-hidden="true" />
            </button>
            <button
              type="button"
              data-bezel-button="next"
              disabled={isOff}
              aria-label={t.workbench.btnNext}
              onClick={pb.nextCategory}
              className="min-h-11 min-w-11 px-2.5 border border-[rgba(234,234,234,0.16)] bg-[#191919] text-[#EAEAEA] rounded-[2px] inline-flex items-center justify-center cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ChevronRight className="size-4" aria-hidden="true" />
            </button>
            <button
              type="button"
              data-bezel-button="playPause"
              disabled={isOff}
              aria-label={
                isRunning
                  ? t.workbench.pause
                  : isPaused
                    ? t.workbench.resume
                    : isCompleted
                      ? t.workbench.replay
                      : t.workbench.play
              }
              onClick={pb.togglePlayPause}
              className={cn(
                "min-h-11 min-w-11 px-2.5 border rounded-[2px] inline-flex items-center justify-center cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed",
                isRunning
                  ? "border-[#FF5A1F] bg-[rgba(255,90,31,0.16)] text-[#FF8B42]"
                  : "border-[rgba(234,234,234,0.16)] bg-[#191919] text-[#EAEAEA]"
              )}
            >
              {isRunning ? (
                <Pause className="size-4" aria-hidden="true" />
              ) : (
                <Play className="size-4" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>
      </div>
    );
  }

  return innerSurface;
}

interface ExpandedTerminalDialogProps {
  open: boolean;
  locale: Locale;
  playback: TerminalPlaybackController;
  onClose: () => void;
  restoreFocusTo?: React.RefObject<HTMLButtonElement | null>;
}

export function ExpandedTerminalDialog({
  open,
  locale,
  playback,
  onClose,
  restoreFocusTo,
}: ExpandedTerminalDialogProps) {
  const t = COPY[locale];
  const dialogRef = React.useRef<HTMLDialogElement>(null);
  const collapseBtnRef = React.useRef<HTMLButtonElement>(null);

  React.useEffect(() => {
    const dialog = dialogRef.current;
    if (!open || !dialog) return;
    dialog.showModal();
    collapseBtnRef.current?.focus();
    return () => {
      dialog.close();
      if (document.activeElement === document.body) {
        restoreFocusTo?.current?.focus({ preventScroll: true });
      }
    };
  }, [open, restoreFocusTo]);

  return (
    <dialog
      ref={dialogRef}
      aria-label={t.workbench.dialogLabel}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      className="fixed inset-0 m-auto w-[calc(100%_-_1rem)] sm:w-[calc(100%_-_3rem)] max-w-[1180px] h-[min(88dvh,720px)] max-h-none p-0 border border-[#a74c27] bg-[#0C0C0C] text-[#EAEAEA] shadow-2xl backdrop:bg-[#0C0C0C]/90"
    >
      {open && (
        <InteractiveTerminal
          locale={locale}
          playback={playback}
          variant="expanded"
          collapseButtonRef={collapseBtnRef}
          onCollapse={onClose}
        />
      )}
    </dialog>
  );
}
