import type { UseQueryResult } from "@tanstack/react-query";
import { useId, type ReactNode } from "react";

export function Page({ title, intro, actions, children }: { title: string; intro?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="mx-auto max-w-[1280px] px-5 py-7 md:px-9">
      <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div><h1>{title}</h1>{intro && <p className="mt-1 max-w-[70ch] text-muted">{intro}</p>}</div>
        {actions && <div className="flex flex-wrap items-end gap-3">{actions}</div>}
      </header>
      <div className="grid gap-5">{children}</div>
    </div>
  );
}
export function Panel({ title, note, children, className = "" }: { title?: string; note?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`panel ${className}`} aria-label={title}>
      {title && <h2>{title}</h2>}
      {note && <p className="mt-0.5 mb-3 max-w-[75ch] text-muted">{note}</p>}
      <div className={title && !note ? "mt-3" : ""}>{children}</div>
    </section>
  );
}
export const Problem = ({ error }: { error: unknown }) => (
  <p role="alert" className="rounded-[5px] border border-threat bg-surface px-4 py-3 text-threat-ink">{(error as Error).message}</p>
);
export const Empty = ({ children }: { children: ReactNode }) => <div className="rounded-md border border-dashed border-line px-5 py-10 text-center text-muted">{children}</div>;
export const Loading = ({ what = "data" }: { what?: string }) => <p role="status" className="py-6 text-muted">Loading {what}…</p>;

export function Query<T>({ q, what, children }: { q: UseQueryResult<T>; what?: string; children: (d: T) => ReactNode }) {
  if (q.isPending) return <Loading what={what} />;
  if (q.isError) return <Problem error={q.error} />;
  return <>{children(q.data)}</>;
}
export function Select({ label, value, onChange, options, disabled }: { label: string; value: string | number; onChange: (v: string) => void; options: [string | number, string][]; disabled?: boolean }) {
  const id = useId();
  return (
    <div className="grid min-w-0 gap-1"><label htmlFor={id} className="text-muted">{label}</label>
      <select id={id} className="field max-w-[320px]" value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
        {options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}
      </select></div>
  );
}
export function Input({ label, ...p }: { label: string } & React.ComponentProps<"input">) {
  const id = useId();
  return <div className="grid min-w-0 gap-1"><label htmlFor={id} className="text-muted">{label}</label><input id={id} className="field" {...p} /></div>;
}
const TONES = { threat: "bg-threat", anomaly: "bg-anomaly", ok: "bg-[#2e9c78]", idle: "bg-muted", info: "bg-benign" };
/** Status text with a coloured mark: the words carry the meaning, never the colour alone. */
export const Mark = ({ tone, children }: { tone: keyof typeof TONES; children: ReactNode }) => (
  <span className="inline-flex items-center gap-2"><i aria-hidden className={`size-2 shrink-0 rounded-[2px] ${TONES[tone]}`} />{children}</span>
);
export const triageTone = (t: string): keyof typeof TONES => (t.startsWith("predicted") ? "threat" : t.startsWith("anomaly") ? "anomaly" : "idle");
export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[repeat(auto-fit,minmax(165px,1fr))] gap-x-6 gap-y-3">
      {items.map(([k, v]) => <div key={k} className="min-w-0"><dt className="text-muted">{k}</dt><dd className="overflow-hidden text-[17px] font-[560] text-ellipsis">{v}</dd></div>)}
    </dl>
  );
}
export const Table = ({ head, children }: { head: ReactNode[]; children: ReactNode }) => (
  <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Scrollable table"><table className="w-full"><thead><tr>{head.map((h, i) => <th key={i} scope="col">{h}</th>)}</tr></thead><tbody>{children}</tbody></table></div>
);
export function Pager({ offset, limit, total, go }: { offset: number; limit: number; total: number; go: (o: number) => void }) {
  return (
    <div className="mt-3 flex items-center gap-3 text-muted">
      <button className="btn" disabled={offset === 0} onClick={() => go(Math.max(0, offset - limit))}>Previous</button>
      <button className="btn" disabled={offset + limit >= total} onClick={() => go(offset + limit)}>Next</button>
      <span>{total === 0 ? "No results" : `${(offset + 1).toLocaleString()}–${Math.min(offset + limit, total).toLocaleString()} of ${total.toLocaleString()}`}</span>
    </div>
  );
}
