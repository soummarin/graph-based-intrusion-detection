import { Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { clock, COLORS, dec, int, pct } from "../lib/format";
import type { Contribution, Point } from "../lib/api";

const axis = { stroke: "#2b434f", tick: { fill: "#9db2bc", fontSize: 12 }, tickLine: false } as const;
const tip = { contentStyle: { background: "#1e333e", border: "1px solid #55707d", borderRadius: 5, color: "#e6eef1" }, itemStyle: { color: "#e6eef1" }, labelStyle: { color: "#9db2bc" } };
const ink = (v: string) => <span style={{ color: "#e6eef1" }}>{v}</span>;

/** One bar per minute: the shared instrument for finding and selecting a moment in the traffic. */
export function MinuteStrip({ points, selected, onSelect, height = 76 }: { points: (Point & { window?: number })[]; selected?: number | null; onSelect?: (w: number) => void; height?: number }) {
  const max = Math.max(1, ...points.map((p) => p.flows));
  const H = (n: number) => (n === 0 ? 0 : Math.max(2, (Math.sqrt(n / max)) * (height - 4)));
  return (
    <figure>
      <div className="flex items-end gap-[2px]" style={{ height }}>
        {points.map((p, i) => {
          const bad = p.flows ? p.malicious / p.flows : 0, h = H(p.flows), on = selected != null && selected === p.window;
          const label = `${clock(p.t)}, ${int(p.flows)} flows, ${int(p.malicious)} malicious, ${int(p.anomalies)} anomalous`;
          const body = <span className="flex w-full flex-col justify-end overflow-hidden rounded-t-[3px]" style={{ height: h }}>
            <span className="block w-full bg-threat" style={{ height: `${bad * 100}%` }} /><span className="block w-full flex-1 bg-benign" /></span>;
          return onSelect && p.window != null
            ? <button key={i} title={label} aria-label={label} aria-pressed={on} onClick={() => onSelect(p.window!)} className={`flex h-full min-w-[3px] max-w-[26px] flex-1 items-end rounded-t-[3px] hover:bg-raised ${on ? "bg-raised ring-2 ring-accent" : ""}`}>{body}</button>
            : <span key={i} title={label} className="flex h-full min-w-[3px] max-w-[26px] flex-1 items-end">{body}</span>;
        })}
      </div>
      <figcaption className="mt-2 flex flex-wrap gap-x-5 gap-y-1 border-t border-line pt-2 text-muted">
        {points.length > 0 && <span>{clock(points[0].t)} to {clock(points.at(-1)!.t)}, one bar per minute, height on a square-root scale</span>}
        <span className="inline-flex items-center gap-2"><i className="size-2.5 rounded-[2px] bg-benign" />Benign</span>
        <span className="inline-flex items-center gap-2"><i className="size-2.5 rounded-[2px] bg-threat" />Predicted malicious</span>
      </figcaption>
    </figure>
  );
}

export function Bars({ data, format = int, height, color = COLORS[0] }: { data: { name: string; value: number }[]; format?: (n: number) => string; height?: number; color?: string }) {
  return (
    <ResponsiveContainer width="100%" height={height ?? data.length * 32 + 34}>
      <BarChart data={data} layout="vertical" margin={{ left: 0, right: 64, top: 0, bottom: 0 }}>
        <XAxis type="number" hide /><YAxis type="category" dataKey="name" width={170} {...axis} axisLine={false} />
        <Tooltip {...tip} cursor={{ fill: "#1e333e" }} formatter={(v) => [format(Number(v)), "Value"]} />
        <Bar dataKey="value" barSize={14} radius={[0, 4, 4, 0]} fill={color} isAnimationActive={false} label={{ position: "right", fill: "#e6eef1", fontSize: 12, formatter: (v: unknown) => format(Number(v)) }} />
      </BarChart>
    </ResponsiveContainer>
  );
}

export function Contributions({ data, unit }: { data: Contribution[]; unit: string }) {
  const rows = data.map((d) => ({ name: d.feature.replace(/_/g, " "), value: d.contribution }));
  return (
    <>
      <p className="mb-2 flex flex-wrap gap-x-5 text-muted"><span className="inline-flex items-center gap-2"><i className="size-2.5 rounded-[2px] bg-threat" />Pushes toward malicious</span>
        <span className="inline-flex items-center gap-2"><i className="size-2.5 rounded-[2px] bg-benign" />Pushes toward benign</span><span>Unit: {unit}</span></p>
      <ResponsiveContainer width="100%" height={rows.length * 28 + 30}>
        <BarChart data={rows} layout="vertical" margin={{ right: 24 }}>
          <CartesianGrid horizontal={false} stroke="#2b434f" /><XAxis type="number" {...axis} tickFormatter={(v) => dec(Number(v), 2)} />
          <YAxis type="category" dataKey="name" width={200} {...axis} axisLine={false} />
          <Tooltip {...tip} cursor={{ fill: "#1e333e" }} formatter={(v) => [dec(Number(v), 4), "Contribution"]} />
          <Bar dataKey="value" barSize={12} radius={3} isAnimationActive={false}>{rows.map((r) => <Cell key={r.name} fill={r.value > 0 ? COLORS[1] : COLORS[0]} />)}</Bar>
        </BarChart>
      </ResponsiveContainer>
    </>
  );
}

export function Lines({ data, x, series, xLabel, format = (n) => dec(n), domain }: { data: Record<string, number | string>[]; x: string; series: string[]; xLabel: string; format?: (n: number) => string; domain?: [number | "auto", number | "auto"] }) {
  return (
    <ResponsiveContainer width="100%" height={290}>
      <LineChart data={data} margin={{ left: 4, right: 20, top: 8, bottom: 18 }}>
        <CartesianGrid vertical={false} stroke="#2b434f" />
        <XAxis dataKey={x} {...axis} label={{ value: xLabel, position: "insideBottom", offset: -10, fill: "#9db2bc", fontSize: 12 }} />
        <YAxis {...axis} axisLine={false} width={56} domain={domain ?? ["auto", "auto"]} tickFormatter={(v) => format(Number(v))} />
        <Tooltip {...tip} formatter={(v, n) => [format(Number(v)), n]} />
        {series.length > 1 && <Legend verticalAlign="top" align="left" formatter={ink} iconType="plainline" wrapperStyle={{ paddingBottom: 8 }} />}
        {series.map((s, i) => <Line key={s} dataKey={s} stroke={COLORS[i]} strokeWidth={2} strokeDasharray={["", "7 3", "2 3", "10 3 2 3", "4 4"][i]} dot={{ r: 3, strokeDasharray: "" }} isAnimationActive={false} />)}
      </LineChart>
    </ResponsiveContainer>
  );
}

/** Row-normalised confusion matrix: one hue, light text only where contrast allows. */
export function Confusion({ matrix, classes }: { matrix: number[][]; classes: string[] }) {
  return (
    <div className="overflow-x-auto"><table><caption className="pb-2 text-left text-muted">Rows: actual class. Columns: predicted class. Shade: share of the row.</caption>
      <thead><tr><th />{classes.map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
      <tbody>{matrix.map((r, i) => { const t = r.reduce((a, b) => a + b, 0) || 1; return (
        <tr key={i}><th scope="row">{classes[i]}</th>{r.map((v, j) => <td key={j} className="!px-3" title={pct(v / t, 2)} style={{ background: `rgba(59,150,200,${(v / t) * 0.55})` }}>{int(v)}</td>)}</tr>); })}</tbody></table></div>
  );
}
