import { cn } from "@/lib/utils";

export function Separator({
  className,
  orientation = "horizontal",
}: {
  className?: string;
  orientation?: "horizontal" | "vertical";
}) {
  return (
    <div
      role="separator"
      aria-orientation={orientation}
      className={cn(
        orientation === "horizontal"
          ? "h-px w-full bg-[rgba(234,234,234,0.10)]"
          : "w-px h-full bg-[rgba(234,234,234,0.10)]",
        className
      )}
    />
  );
}
