import type { ReactNode } from "react";

interface PageHeaderProps {
  eyebrow?: string;
  title: string;
  description?: ReactNode;
  children?: ReactNode;
}

export function PageHeader({
  eyebrow,
  title,
  description,
  children,
}: PageHeaderProps) {
  return (
    <header className="flex flex-col gap-3 mb-6">
      {eyebrow ? (
        <span className="text-xs uppercase tracking-[0.2em] opacity-60 font-mono">
          {eyebrow}
        </span>
      ) : null}
      <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight">
        {title}
      </h1>
      {description ? (
        <p className="text-sm sm:text-base opacity-75 max-w-3xl">{description}</p>
      ) : null}
      {children ? <div className="pt-1">{children}</div> : null}
    </header>
  );
}
