import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Bars } from "../components/charts";
import { RunGate, RunSelect } from "../components/RunPicker";
import { Facts, Page, Panel, Query, Table } from "../components/ui";
import { get, type Pattern } from "../lib/api";
import { clock, COLORS, dec, int, pct, words } from "../lib/format";
import { useRunChoice } from "../lib/hooks";

type A = { nodes: { address: string; window: number; t: string; score: number; reasons: string[] }[]; detector_alert_rate: Record<string, number>; agreement: { both: number; classifier_only: number; anomaly_only: number; neither: number }; patterns: Pattern[] };
export default function Anomalies() {
  const c = useRunChoice(), id = c.run?.id, q = useQuery({ queryKey: ["anomalies", id], enabled: !!id, queryFn: () => get<A>(`/runs/${id}/anomalies`) }), s = c.run?.summary;
  return (
    <Page title="Anomaly analysis" intro="Three unsupervised detectors look for unusual traffic without knowing what an attack is. Unusual does not mean malicious." actions={<RunSelect c={c} />}>
      <RunGate c={c}><Query q={q} what="anomalies">{(a) => <>
        <Panel title="Agreement with the classifier" note="A flow counts as anomalous when its addresses behave unusually, or when both flow-level detectors alert.">
          <Facts items={[["Both flag it", int(a.agreement.both)], ["Classifier only", int(a.agreement.classifier_only)], ["Anomaly only", int(a.agreement.anomaly_only)], ["Neither", int(a.agreement.neither)]]} />
          {s?.triage_with_labels && <><h2 className="mt-6 mb-2">Checked against the labels in this file</h2><Facts items={[...Object.entries(s.triage_with_labels).map(([k, v]) => [words(k), int(v)] as [string, string]), ["Attacks found by anomaly alone", pct(s.anomaly_evaluation?.recall)], ["Benign flows called anomalous", pct(s.anomaly_evaluation?.fpr, 2)]]} /></>}
        </Panel>
        <Panel title="Share of flows above each detector's alert level"><Bars data={Object.entries(a.detector_alert_rate).map(([k, v]) => ({ name: words(k), value: v }))} format={(v) => pct(v)} color={COLORS[2]} /></Panel>
        <Panel title="Addresses with unusual structure" note="Score 1 is the 99.9th percentile of attack-free reference traffic.">
          {a.nodes.length ? <Table head={["Address", "Minute", "Score", "What is unusual", ""]}>{a.nodes.map((n) => <tr key={n.address + n.window}><td>{n.address}</td><td>{clock(n.t)}</td><td>{dec(n.score, 2)}</td><td className="!whitespace-normal">{n.reasons.map((r) => r[0].toUpperCase() + r.slice(1)).join(". ")}</td><td><Link className="text-accent underline" to={`/graph?run=${id}&window=${n.window}&address=${encodeURIComponent(n.address)}`}>View graph</Link></td></tr>)}</Table> : <p className="text-muted">No address exceeds the reference level.</p>}</Panel>
        <Panel title="Patterns across the whole file">{a.patterns.length ? <Table head={["Pattern", "Source", "Target", "Detail"]}>{a.patterns.map((p, i) => <tr key={i}><td>{words(p.pattern)}</td><td>{p.source}</td><td>{p.target ?? "Many"}</td><td>{p.detail}</td></tr>)}</Table> : <p className="text-muted">No pattern matched.</p>}</Panel>
      </>}</Query></RunGate>
    </Page>
  );
}
