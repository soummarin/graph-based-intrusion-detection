import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { Contributions } from "../components/charts";
import { NetworkGraph } from "../components/NetworkGraph";
import { RunGate, RunSelect } from "../components/RunPicker";
import { Empty, Facts, Mark, Page, Panel, Query, Select, Table, triageTone } from "../components/ui";
import { get, query, type Detection, type Explanation, type NodeFeature } from "../lib/api";
import { day, dec, int, pct, proto, TRIAGE, words } from "../lib/format";
import { useParam, useRunChoice } from "../lib/hooks";

const NAMES: Record<string, string> = { shap: "Feature contributions (SHAP)", graph: "Graph evidence (GNNExplainer)", attention: "Attention weights" };
const UNITS: Record<string, string> = { flow_duration: "Duration", total_fwd_packets: "Packets sent", total_backward_packets: "Packets returned", total_length_of_fwd_packets: "Bytes sent", total_length_of_bwd_packets: "Bytes returned", flow_bytes_s: "Bytes per second", flow_packets_s: "Packets per second" };
const faithful = (f: NonNullable<Explanation["fidelity"]>) => Math.abs(f.logit - f.logit_without_top10pct_flows) > Math.abs(f.logit - f.logit_without_random10pct_flows);
const NodeList = ({ title, rows, reasons }: { title: string; rows: NodeFeature[]; reasons: string[] }) => (
  <div><h2 className="mb-1 break-all">{title}</h2>{reasons.map((r) => <p key={r} className="text-anomaly-ink">{r[0].toUpperCase() + r.slice(1)}</p>)}
    <Table head={["Behaviour this minute", "Value", "Importance"]}>{rows.map((r) => <tr key={r.feature}><td>{words(r.feature)}</td><td>{int(Math.round(r.value * 10) / 10)}</td><td>{dec(r.importance, 2)}</td></tr>)}</Table></div>
);

export function View({ e }: { e: Explanation }) {
  const f = e.flow, malicious = f.predicted_class !== "Benign";
  const g = useMemo(() => {
    if (!e.edges) return null;
    const names = new Set([f.source, f.destination, ...e.edges.flatMap((x) => [x.source, x.target])]), max = Math.max(...e.edges.map((x) => x.importance), 1e-6), min = Math.min(...e.edges.map((x) => x.importance));
    return { nodes: [...names].map((id) => ({ id, size: id === f.source || id === f.destination ? 30 : 14, tone: id === f.source || id === f.destination ? "focus" as const : "benign" as const })),
      edges: e.edges.map((x) => ({ source: x.source, target: x.target, width: 1 + 6 * (x.importance - min) / (max - min || 1), tone: x.source === f.source && x.target === f.destination ? "threat" as const : "benign" as const })) };
  }, [e, f]);
  return <>
    <Panel title={`${malicious ? f.predicted_class === "Malicious" ? "Predicted malicious" : `Predicted ${f.predicted_class}` : "Predicted benign"}, ${pct(f.probability)} probability of attack`}>
      <Facts items={[["Source", f.source], ["Destination", `${f.destination}:${f.destination_port}`], ["Protocol", proto(f.protocol)], ["Time", day(f.timestamp)], ["Raw score / threshold", `${dec(f.score)} / ${dec(f.threshold)}`], ["Assessment", <Mark tone={triageTone(f.triage)}>{TRIAGE[f.triage]}</Mark>], ...(f.true_label ? [["Actual label", f.true_label] as [string, string]] : []), ...Object.entries(f.features).map(([k, v]) => [UNITS[k] ?? words(k), k === "flow_duration" ? `${(v / 1e6).toFixed(3)} s` : int(Math.round(v))] as [string, string])]} />
    </Panel>
    {e.features && <Panel title="Which features moved the prediction" note={`Starting from the average of ${dec(e.base_value)}, these contributions lead to ${dec(e.output)}. Only the 15 largest are drawn.`}><Contributions data={e.features} unit={e.unit!} /></Panel>}
    {g && <Panel title="Which connections the prediction relied on" note={`Thicker arrows mattered more. ${int(e.explained_flows)} ${e.sampled ? `of ${int(e.subgraph_flows)} neighbouring flows were sampled` : "neighbouring flows were examined"}.`}><NetworkGraph {...g} height={420} label="Explanation graph" />
      {e.fidelity && <div className="mt-4"><h2>Does the explanation hold up?</h2><p className="mb-2 text-muted">The model was run again with flows removed. If the explanation is useful, removing the important ones changes the output more than removing random ones.</p>
        <Facts items={[["Original log-odds", dec(e.fidelity.logit, 2)], ["Without top 10% of flows", dec(e.fidelity.logit_without_top10pct_flows, 2)], ["Without random 10%", dec(e.fidelity.logit_without_random10pct_flows, 2)]]} />
        <p className="mt-3"><Mark tone={faithful(e.fidelity) ? "ok" : "threat"}>{faithful(e.fidelity) ? "Passed: the highlighted flows matter more than random ones." : "Failed: removing the highlighted flows changed no more than removing random ones. Do not rely on this graph."}</Mark></p></div>}</Panel>}
    {e.node_features && <Panel title="How the two addresses behaved"><div className="grid gap-6 lg:grid-cols-2"><NodeList title={`Source ${f.source}`} rows={e.node_features.source} reasons={e.structural_reasons.source} /><NodeList title={`Destination ${f.destination}`} rows={e.node_features.destination} reasons={e.structural_reasons.destination} /></div></Panel>}
    {e.edge_features && <Panel title="Which attributes of this flow mattered" note="Integrated gradients, measured from an average training flow."><Contributions data={e.edge_features} unit="log-odds" /></Panel>}
    {e.attention && <Panel title="Attention on incoming messages" note="Compare attention with the equal-share column: only a large difference says the model favoured a neighbour. Attention is not proof of importance."><Table head={["Receiver", "Sender", "Flows", "Attention", "Equal share"]}>{e.attention.map((a) => <tr key={a.receiver + a.sender}><td>{a.receiver}</td><td>{a.sender}</td><td>{int(a.flows)}</td><td>{pct(a.attention, 2)}</td><td>{pct(a.uniform_share, 2)}</td></tr>)}</Table></Panel>}
    <p className="max-w-[80ch] text-muted">{e.caveat}</p>
  </>;
}

export default function Explain() {
  const c = useRunChoice(), id = c.run?.id, [row, setRow] = useParam("row"), [m, setM] = useParam("method");
  const model = useQuery({ queryKey: ["model", c.run?.model_id], enabled: !!c.run, queryFn: () => get<{ explanation_methods: string[] }>(`/models/${c.run!.model_id}`) });
  const top = useQuery({ queryKey: ["top", id], enabled: !!id, queryFn: () => get<{ items: Detection[] }>(`/runs/${id}/detections${query({ limit: 40 })}`) });
  const methods = model.data?.explanation_methods ?? [], method = m && methods.includes(m) ? m : methods[0], flow = row ?? (top.data?.items[0] ? String(top.data.items[0].row) : null);
  const q = useQuery({ queryKey: ["explanation", id, flow, method], enabled: !!id && flow != null && !!method, staleTime: Infinity, queryFn: () => get<Explanation>(`/runs/${id}/explanations/${flow}${query({ method })}`) });
  const items = top.data?.items ?? [], opts: [string, string][] = items.map((d) => [String(d.row), `Flow ${d.row}: ${d.source_ip} to ${d.destination_ip}:${d.destination_port}`]);
  if (flow && !opts.some(([v]) => v === flow)) opts.unshift([flow, `Flow ${flow}`]);
  return (
    <Page title="Explanations" intro="See what a model used to classify one flow, computed from the trained model on request." actions={<><RunSelect c={c} />{flow && <Select label="Flow" value={flow} onChange={(v) => setRow(v)} options={opts} />}{methods.length > 1 && <Select label="Method" value={method} onChange={(v) => setM(v)} options={methods.map((x) => [x, NAMES[x]])} />}</>}>
      <RunGate c={c}>{top.isSuccess && flow == null ? <Empty>This run flagged no flows, so there is nothing to explain.</Empty> : <Query q={q} what="explanation">{(e) => <View e={e} />}</Query>}</RunGate>
    </Page>
  );
}
