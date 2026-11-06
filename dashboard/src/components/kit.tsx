import { Badge, Card } from "@tremor/react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { METHOD_COLOR, SEVERITY_COLOR, SEVERITY_TEXT, ago } from "../ui";

export function MethodBadge({ method, hint }: { method: string; hint?: string }) {
  const color = hint ?? METHOD_COLOR[method] ?? "slate";
  return (
    <Badge color={color} className="num w-[64px] justify-center rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold tracking-normal">
      {method}
    </Badge>
  );
}

/** The audit tag of the inventory: a Shadow API is red, an official-contract endpoint green. */
export function AuditTag({ classification, label }: { classification: string; label: string }) {
  const tone = classification === "shadow" ? "red" : classification === "documented" ? "emerald" : classification === "accepted" ? "blue" : "slate";
  return (
    <Badge color={tone} className="rounded text-[11px] font-medium">
      {label}
    </Badge>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <Badge color={SEVERITY_COLOR[severity] ?? "slate"} className="rounded text-[10.5px] font-semibold uppercase tracking-wide">
      {SEVERITY_TEXT[severity] ?? severity}
    </Badge>
  );
}

export function PageHeader({ title, subtitle, right }: { title: string; subtitle?: string; right?: ReactNode }) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-[22px] font-semibold tracking-tightest text-ink-50">{title}</h1>
        {subtitle && <p className="mt-1 max-w-2xl text-[13px] text-ink-300">{subtitle}</p>}
      </div>
      {right}
    </header>
  );
}

export function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: ReactNode; tone?: "red" | "amber" | "emerald" }) {
  const color = tone === "red" ? "text-red-400" : tone === "amber" ? "text-amber-400" : tone === "emerald" ? "text-emerald-400" : "text-ink-50";
  return (
    <Card className="!rounded-md !bg-ink-850 !p-4 !shadow-none !ring-0 border !border-ink-700">
      <div className="label">{label}</div>
      <div className={`num mt-2 text-[28px] font-semibold leading-none tracking-tightest ${color}`}>{value}</div>
      {hint && <div className="mt-2 text-[12px] text-ink-300">{hint}</div>}
    </Card>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="panel flex flex-col items-center justify-center gap-1 px-6 py-14 text-center">
      <div className="text-[14px] font-medium text-ink-100">{title}</div>
      {children && <div className="max-w-md text-[12.5px] text-ink-300">{children}</div>}
    </div>
  );
}

export function ErrorNote({ error }: { error: Error | null }) {
  if (!error) return null;
  return (
    <div role="alert" className="mb-4 rounded-md border border-red-500/30 bg-red-500/5 px-3 py-2 text-[12.5px] text-red-300">
      {error.message}
    </div>
  );
}

/** Polls `load` every `every` ms ("live" data) and keeps the last successful value on transient failures. */
export function usePoll<T>(load: () => Promise<T>, every = 10000, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [at, setAt] = useState<number | null>(null);
  const loadRef = useRef(load);
  loadRef.current = load;
  const run = useCallback(async () => {
    try {
      setData(await loadRef.current());
      setError(null);
      setAt(Date.now());
    } catch (e) {
      setError(e as Error);
    }
  }, []);
  useEffect(() => {
    setData(null);
    void run();
    const id = window.setInterval(() => void run(), every);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [every, run, ...deps]);
  return { data, error, at, reload: run };
}

export function LiveIndicator({ at, error }: { at: number | null; error: Error | null }) {
  const [, tick] = useState(0);
  useEffect(() => {
    const id = window.setInterval(() => tick((n) => n + 1), 1000);
    return () => window.clearInterval(id);
  }, []);
  const stale = !!error;
  return (
    <div className="flex items-center gap-2 text-[11.5px] text-ink-300" aria-live="polite">
      <span className={`inline-block h-1.5 w-1.5 rounded-full ${stale ? "bg-amber-400" : "live-dot bg-emerald-400"}`} />
      <span className="label !text-ink-300">{stale ? "Sin conexión" : "En vivo"}</span>
      <span className="num text-ink-400">{at ? ago(new Date(at).toISOString()) : "…"}</span>
    </div>
  );
}
