import { useState } from "react";
import { Confusion, Lines } from "../components/charts";
import { Empty, Page, Panel, Query, Select, Table } from "../components/ui";
import type { Stat, SummaryRow } from "../lib/api";
import { COLORS, dec, pct, PROTOCOLS } from "../lib/format";
import { useParam, useSummary } from "../lib/hooks";

const METRICS = { macro_f1: "Macro F1", pr_auc: "PR-AUC", recall: "Recall", fpr: "False positive rate" } as const;
type M = keyof typeof METRICS;
const span = (s: Stat) => (s ? `${dec(s.mean)}${s.max - s.min >= 0.0005 ? ` (${dec(s.min)}–${dec(s.max)})` : ""}` : "n/a");
const tone = (m: string) => (m === "attacker_ip_rule" ? "#9db2bc" : ["gcn", "sage", "gat"].includes(m) ? COLORS[1] : m.endsWith("_graph") ? COLORS[2] : COLORS[0]);

/** Dot = mean, line = range over seeds, on a common 0–1 axis. */
function Dots({ rows, metric }: { rows: SummaryRow[]; metric: M }) {
  return <div className="grid gap-1">{rows.map((r) => { const s = r[metric]; return (
    <div key={r.model} className="grid grid-cols-[minmax(110px,190px)_1fr_52px] items-center gap-3" title={`${r.display}: ${span(s)}`}>
      <span>{r.display}</span><span className="relative h-5 border-x border-line before:absolute before:inset-x-0 before:top-1/2 before:border-t before:border-line">
        {s && <><i className="absolute top-1/2 h-[2px] -translate-y-1/2" style={{ left: `${s.min * 100}%`, width: `${(s.max - s.min) * 100}%`, background: tone(r.model) }} /><i className="absolute top-1/2 size-[11px] -translate-1/2 rounded-full ring-2 ring-surface" style={{ left: `${s.mean * 100}%`, background: tone(r.model) }} /></>}</span>
      <span className="text-right">{dec(s?.mean)}</span></div>); })}
    <div className="grid grid-cols-[minmax(110px,190px)_1fr_52px] gap-3 text-muted"><span /><span className="flex justify-between"><span>0</span><span>0.5</span><span>1</span></span></div></div>;
}

export default function Compare() {
  const q = useSummary(), [p, setP] = useParam("protocol"), [t, setT] = useParam("task"), [metric, setMetric] = useState<M>("pr_auc"), [pick, setPick] = useParam("model");
  const task = t ?? "binary";
  return (
    <Page title="Model comparison" intro="Every model scored on exactly the same held-out flows. Near-duplicates of training flows are excluded.">
      <Query q={q} what="experiments">{(all) => {
        const protocols = [...new Set(all.filter((r) => r.task === task).map((r) => r.protocol))].sort((a, b) => Object.keys(PROTOCOLS).indexOf(a) - Object.keys(PROTOCOLS).indexOf(b)), protocol = p && protocols.includes(p) ? p : protocols.includes("temporal") ? "temporal" : protocols[0];
        const rows = all.filter((r) => r.task === task && r.protocol === protocol).sort((a, b) => (b[metric]?.mean ?? -1) - (a[metric]?.mean ?? -1));
        if (!rows.length) return <Empty>No experiment results found. Run scripts/run_experiments.py, then import them on the Experiments page.</Empty>;
        const one = rows.find((r) => r.model === pick) ?? rows[0], split = rows.filter((r) => r.attacker_split && ["xgboost", "xgboost_graph", "gcn", "sage", "gat"].includes(r.model));
        const metrics = task === "multiclass" ? (["macro_f1", "pr_auc"] as M[]) : (Object.keys(METRICS) as M[]);
        const hist = one.history.val?.map((v, i) => ({ step: i + 1, Validation: v, ...(one.history.train_loss ? { "Training loss": one.history.train_loss[i] } : {}) }));
        return <>
          <div className="flex flex-wrap gap-3"><Select label="Task" value={task} onChange={(v) => { setT(v, ["protocol"]); if (v === "multiclass" && !["macro_f1", "pr_auc"].includes(metric)) setMetric("macro_f1"); }} options={[["binary", "Benign or malicious"], ["multiclass", "Attack family"]]} /><Select label="Test condition" value={protocol} onChange={(v) => setP(v)} options={protocols.map((x) => [x, PROTOCOLS[x] ?? x])} />
            <Select label="Metric" value={metric} onChange={(v) => setMetric(v as M)} options={metrics.map((k) => [k, METRICS[k]])} /></div>
          <Panel title={`${METRICS[metric]}, ${(PROTOCOLS[protocol] ?? protocol).toLowerCase()}`} note={<span className="flex flex-wrap gap-x-5"><span>Dot: mean of {rows[0].seeds} seeds. Line: range.</span>{[["Flow features only", COLORS[0]], ["Tabular with graph features", COLORS[2]], ["Graph neural network", COLORS[1]], ["Shortcut control", "#9db2bc"]].map(([n, c]) => <span key={n} className="inline-flex items-center gap-2"><i className="size-2.5 rounded-full" style={{ background: c }} />{n}</span>)}</span>}><Dots rows={rows} metric={metric} /></Panel>
          <Panel title="All metrics" note="Mean over seeds, with the range in brackets when seeds differ."><Table head={["Model", ...metrics.map((k) => METRICS[k]), "Training time", "Inference per minute of traffic"]}>{rows.map((r) => <tr key={r.model}><td>{r.display}</td>{metrics.map((k) => <td key={k}>{span(r[k])}</td>)}<td>{r.train_seconds.toFixed(1)} s</td><td>{r.ms_per_window ? `${r.ms_per_window.toFixed(1)} ms` : "n/a"}</td></tr>)}</Table></Panel>
          <Panel title="One model in detail"><div className="mb-4"><Select label="Model" value={one.model} onChange={(v) => setPick(v)} options={rows.map((r) => [r.model, r.display])} /></div>
            <div className="grid items-start gap-6 lg:grid-cols-2"><Confusion matrix={one.confusion} classes={one.classes} />
              {one.per_class ? <Table head={["Class", "Precision", "Recall", "F1", "Flows"]}>{Object.entries(one.per_class).map(([k, v]) => <tr key={k}><td>{k}</td><td>{dec(v.precision)}</td><td>{dec(v.recall)}</td><td>{dec(v.f1)}</td><td>{v.support.toLocaleString()}</td></tr>)}</Table> : <Table head={["Attack family", "Flows", "Recall"]}>{Object.entries(one.family_recall).map(([k, v]) => <tr key={k}><td>{k}</td><td>{v.flows.toLocaleString()}</td><td>{pct(v.recall)}</td></tr>)}</Table>}</div>
            {hist && hist.length > 1 && <div className="mt-6"><h2 className="mb-2">Learning curve, seed 0</h2><Lines data={hist} x="step" series={Object.keys(hist[0]).filter((k) => k !== "step").reverse()} xLabel={one.model.startsWith("xgboost") ? "Boosting round" : "Epoch"} /></div>}</Panel>
          {task === "binary" && protocol !== "random" && split.length > 0 && <Panel title="What happens when the attacker uses many addresses?" note="Stress test on modified data: the same attack flows, with the single attacker address replaced by several. Flow-only models cannot notice the change.">
            <Lines x="k" xLabel="Number of attacker addresses" format={(v) => pct(v, 0)} domain={[0, 1]} series={split.map((r) => r.display)} data={Object.keys(split[0].attacker_split!).map((k) => ({ k, ...Object.fromEntries(split.map((r) => [r.display, r.attacker_split![k].recall])) }))} /></Panel>}
        </>; }}</Query>
    </Page>
  );
}
