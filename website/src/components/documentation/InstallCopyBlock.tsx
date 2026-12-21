import { CopyCodeBlock } from "./CopyCodeBlock";

interface InstallCopyBlockProps {
  steps: string[];
  copyLabel: string;
  copiedLabel: string;
  copyFailedLabel: string;
  shell?: string;
}

export function InstallCopyBlock({ steps, shell = "bash", ...labels }: InstallCopyBlockProps) {
  return <CopyCodeBlock code={steps.join("\n")} caption={`${shell} · Python ≥3.9`} {...labels} />;
}
