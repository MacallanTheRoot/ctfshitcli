import * as React from "react";
import { Check, Copy } from "lucide-react";

interface CopyCodeBlockProps {
  code: string;
  copyLabel: string;
  copiedLabel: string;
  copyFailedLabel: string;
  caption?: string;
}

export function CopyCodeBlock({ code, copyLabel, copiedLabel, copyFailedLabel, caption = "ctfshitcli" }: CopyCodeBlockProps) {
  const [status, setStatus] = React.useState<"idle" | "copied" | "failed">("idle");

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setStatus("copied");
    } catch {
      setStatus("failed");
    }
  };

  return (
    <div className="border border-[rgba(234,234,234,0.12)] bg-[#141414]">
      <div className="border-b border-[rgba(234,234,234,0.08)] bg-[#191919] px-3.5 py-2 flex items-center justify-between gap-3">
        <span className="font-mono text-[11px] text-[#8E8E98]">{caption}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="min-h-8 px-2.5 font-mono text-[11px] border border-[rgba(234,234,234,0.14)] bg-[#141414] text-[#EAEAEA] hover:border-[rgba(255,90,31,0.45)] inline-flex items-center gap-1.5 rounded-[2px] cursor-pointer transition-colors"
        >
          {status === "copied" ? (
            <>
              <Check className="size-3.5 text-[#34D399]" aria-hidden="true" />
              <span className="text-[#34D399]">{copiedLabel}</span>
            </>
          ) : (
            <>
              <Copy className="size-3.5 text-[#A1A1AA]" aria-hidden="true" />
              <span>{copyLabel}</span>
            </>
          )}
        </button>
      </div>
      <pre className="p-4 font-mono text-[13px] leading-[1.65] text-[#EAEAEA] whitespace-pre-wrap wrap-anywhere m-0">
        <code>{code}</code>
      </pre>
      <p className={status === "failed" ? "text-xs text-[#FF8B42] px-4 pb-3" : "sr-only"} aria-live="polite">
        {status === "failed" ? copyFailedLabel : status === "copied" ? copiedLabel : ""}
      </p>
    </div>
  );
}
