import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap text-sm font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-[#FF8B42] focus-visible:outline-offset-[3px] disabled:pointer-events-none disabled:opacity-45 cursor-pointer rounded-[2px]",
  {
    variants: {
      variant: {
        default: "bg-[#FF5A1F] text-[#0C0C0C] hover:bg-[#FF8B42] font-semibold",
        outline:
          "border border-[rgba(234,234,234,0.16)] bg-[#141414] text-[#EAEAEA] hover:bg-[#191919] hover:border-[rgba(255,90,31,0.38)]",
        ghost:
          "text-[#A1A1AA] hover:text-[#EAEAEA] hover:bg-[#141414]",
        subtle:
          "border border-[rgba(255,90,31,0.38)] bg-[rgba(255,90,31,0.12)] text-[#EAEAEA] hover:bg-[rgba(255,90,31,0.2)]",
      },
      size: {
        default: "min-h-11 px-5 py-2.5",
        sm: "min-h-9 px-3.5 py-1.5 text-xs",
        lg: "min-h-12 px-6 py-3 text-base",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, ...props }, ref) => (
    <button
      ref={ref}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  )
);
Button.displayName = "Button";
