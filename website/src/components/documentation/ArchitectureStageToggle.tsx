import * as React from "react";
import { Layers } from "lucide-react";
import { COPY, type Locale } from "@/data/i18n";
import { ARCHITECTURE_LAYERS } from "@/data/architectureLayers";
import { cn, withBase } from "@/lib/utils";
import { Button } from "../ui/button";

interface ArchitectureStageToggleProps {
  locale: Locale;
}

export function ArchitectureStageToggle({ locale }: ArchitectureStageToggleProps) {
  const t = COPY[locale];
  const [exploded, setExploded] = React.useState(true);
  const [activeIdx, setActiveIdx] = React.useState(0);
  const active = ARCHITECTURE_LAYERS[activeIdx];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-[1.1fr_0.9fr] border border-[rgba(234,234,234,0.12)] bg-[#141414]">
      <div className="border-b lg:border-b-0 lg:border-r border-[rgba(234,234,234,0.10)] bg-[#0C0C0C] flex flex-col">
        <div className="px-4 py-3 border-b border-[rgba(234,234,234,0.10)] bg-[#141414] flex items-center justify-between gap-3">
          <span className="font-mono text-xs text-[#FF8B42]">
            {exploded ? t.architecture.toggleExploded : t.architecture.toggleAssembled}
          </span>
          <Button
            type="button"
            variant="subtle"
            size="sm"
            onClick={() => setExploded((v) => !v)}
          >
            <Layers className="size-3.5" aria-hidden="true" />
            {exploded ? t.architecture.toggleAssembled : t.architecture.toggleExploded}
          </Button>
        </div>
        <div className="p-4 flex-1 flex items-center justify-center">
          <img
            src={withBase(
              exploded ? "/images/fallback_exploded.webp" : "/images/fallback_hero.webp"
            )}
            alt={exploded ? t.architecture.altExploded : t.architecture.altAssembled}
            width={1280}
            height={800}
            className="w-full aspect-[16/10] object-cover"
          />
        </div>
      </div>

      <div className="p-6 flex flex-col justify-between gap-4">
        <div>
          <p className="font-mono text-xs text-[#8E8E98] mb-3">
            {t.architecture.inspectHint}
          </p>
          <div className="flex flex-col border border-[rgba(234,234,234,0.10)] divide-y divide-[rgba(234,234,234,0.10)]">
            {ARCHITECTURE_LAYERS.map((layer, idx) => {
              const isSelected = activeIdx === idx;
              return (
                <button
                  key={layer.id}
                  type="button"
                  aria-pressed={isSelected}
                  onClick={() => setActiveIdx(idx)}
                  className={cn(
                    "text-left px-3.5 py-3 flex items-center justify-between gap-3 transition-colors cursor-pointer",
                    isSelected
                      ? "bg-[rgba(255,90,31,0.12)] text-[#EAEAEA]"
                      : "bg-[#191919]/60 text-[#A1A1AA] hover:bg-[#191919] hover:text-[#EAEAEA]"
                  )}
                >
                  <div className="flex items-center gap-3">
                    <span
                      className={cn(
                        "font-mono text-xs px-1.5 py-0.5 border",
                        isSelected
                          ? "border-[#FF5A1F] text-[#FF8B42]"
                          : "border-[rgba(234,234,234,0.14)] text-[#8E8E98]"
                      )}
                    >
                      {layer.index}
                    </span>
                    <span className="text-sm font-medium">{layer.title[locale]}</span>
                  </div>
                  <span className="font-mono text-[11px] text-[#8E8E98]">
                    {layer.modulePaths[0].split("/").pop()}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="border border-[rgba(255,90,31,0.32)] bg-[#0C0C0C] p-4">
          <div className="font-mono text-xs text-[#FF8B42] mb-1">
            {active.index} · {active.title[locale]}
          </div>
          <p className="text-sm text-[#EAEAEA] mb-2">{active.summary[locale]}</p>
          <p className="font-mono text-xs text-[#34D399] mb-2">{active.invariant[locale]}</p>
          <div className="font-mono text-[11px] text-[#8E8E98]">
            {active.modulePaths.join(" · ")}
          </div>
        </div>
      </div>
    </div>
  );
}
