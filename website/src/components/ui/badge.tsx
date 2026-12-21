import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 font-mono text-[11px] font-medium tracking-[0.04em] px-2.5 py-1 rounded-[2px] border transition-colors",
  {
    variants: {
      variant: {
        default: "border-[rgba(234,234,234,0.14)] bg-[#141414] text-[#A1A1AA]",
        ember: "border-[rgba(255,90,31,0.42)] bg-[rgba(255,90,31,0.12)] text-[#FF8B42]",
        ok: "border-[rgba(52,211,153,0.38)] bg-[rgba(52,211,153,0.10)] text-[#34D399]",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
