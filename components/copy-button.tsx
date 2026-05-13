"use client";

import { useState } from "react";

interface CopyButtonProps {
  value: string;
  label?: string;
  className?: string;
}

export function CopyButton({ value, label = "Salin", className }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  async function handle() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    } catch {
      // ignore
    }
  }

  return (
    <button
      type="button"
      onClick={handle}
      className={className ?? "btn-ghost text-xs"}
      aria-label={label}
      disabled={!value}
    >
      {copied ? "✓ Tersalin" : label}
    </button>
  );
}
