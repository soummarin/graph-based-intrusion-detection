import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Confusion, MinuteStrip } from "../components/charts";
import { RunSelect } from "../components/RunPicker";
import { Empty, Facts, Mark, Page, Pager, Panel, Problem, Query, Select, Table, triageTone } from "../components/ui";
import { download, get, query, send, type Detection, type Run } from "../lib/api";
import { day, dec, int, pct, TRIAGE } from "../lib/format";
import { useDatasets, useModels, useParam, useRunChoice, useSettings } from "../lib/hooks";

function NewRun({ onDone }: { onDone: (id: number) => void }) {
  const ds = useDatasets(), ms = useModels(), st = useSettings(), qc = useQueryClient(), [pre] = useParam("dataset");
  const ready = (ds.data ?? []).filter((d) => d.status === "ready"), active = (ms.data ?? []).filter((m) => m.active);
  const [d, setD] = useState(pre ?? ""), [m, setM] = useState("");
  const dataset = d || String(ready[0]?.id ?? ""), fallback = active.find((x) => x.id === st.data?.default_model_id) ?? active.find((x) => x.kind === "sage" && x.task === "binary") ?? active[0], model = m || String(fallback?.id ?? "");
  const go = useMutation({ mutationFn: () => send<Run>("POST", "/runs", { dataset_id: Number(dataset), model_id: Number(model) }), onSuccess: (r) => { qc.invalidateQueries({ queryKey: ["runs"] }); onDone(r.id); } });
  if (ds.isSuccess && !ready.length) return <Empty>No dataset is ready. <Link className="text-accent underline" to="/datasets">Upload and preprocess one</Link> first.</Empty>;
  return (
    <Panel title="Run detection">
      <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); go.mutate(); }}>
        <Select label="Dataset" value={dataset} onChange={setD} options={ready.map((x) => [x.id, `${x.name} v${x.version}`])} />
        <Select label="Model" value={model} onChange={setM} options={active.map((x) => [x.id, `${x.name} v${x.version}`])} />
        <button className="btn btn-main" disabled={go.isPending || !dataset || !model}>Run detection</button>
      </form>
      {go.isError && <div className="mt-3"><Problem error={go.error} /></div>}
    </Panel>
  );
}

export default function Detections() {
  const c = useRunChoice(), [tri, setTri] = useParam("triage"), [address, setAddress] = useParam("address"), [off, setOff] = useParam("offset"), offset = Number(off ?? 0);
  const [dl, setDl] = useState<unknown>(null);
  const run = c.run, pending = c.runs.data?.filter((r) => r.status === "queued" || r.status === "running") ?? [], failed = c.runs.data?.[0]?.status === "failed" ? c.runs.data[0] : null;
  const q = useQuery({ queryKey: ["detections", run?.id, tri, address, offset], enabled: !!run, placeholderData: (x) => x, queryFn: () => get<{ total: number; items: Detection[] }>(`/runs/${run!.id}/detections${query({ triage: tri, address, offset, limit: 50 })}`) });
  const ev = run?.summary.evaluation;
  return (
    <Page title="Threat detection" intro="Classify every flow in a dataset, then review what was flagged." actions={<RunSelect c={c} />}>
      <NewRun onDone={(id) => c.choose(String(id))} />
      {pending.map((r) => <p key={r.id} role="status"><Mark tone="info">Run {r.id} is {r.status}: {r.model_name} on {r.dataset_name}</Mark></p>)}
      {failed && <Problem error={new Error(`Run ${failed.id} failed: ${failed.error}`)} />}
      {c.runs.isError && <Problem error={c.runs.error} />}
      {run && <>
        <Panel title={`Run ${run.id}: ${run.model_name} on ${run.dataset_name}`}>
          <Facts items={[["Flows", int(run.summary.flows)], ["Classified malicious", <span data-testid="malicious">{int(run.summary.malicious)}</span>], ["Anomalous", int(run.summary.anomalies)], ["Alert threshold", dec(run.threshold)]]} />
          <div className="mt-5"><MinuteStrip points={run.summary.timeline} /></div>
        </Panel>
        {ev && <Panel title="Measured quality on this file" note="The file carries labels, so predictions can be checked. The model never receives them.">
          <div className="grid items-start gap-6 lg:grid-cols-2"><Facts items={[["Precision", pct(ev.precision)], ["Recall", pct(ev.recall)], ["Macro F1", dec(ev.macro_f1)], ["PR-AUC", dec(ev.pr_auc)], ["False positive rate", pct(ev.fpr, 2)], ["Missed attacks", pct(ev.fnr, 2)]]} /><Confusion matrix={ev.confusion} classes={["Benign", "Malicious"]} /></div></Panel>}
        <Panel title="Flagged flows" note={run.summary.flagged_total > run.summary.stored_records ? `Showing the ${int(run.summary.stored_records)} highest-scoring of ${int(run.summary.flagged_total)} flagged flows.` : "An anomaly without a malicious prediction stays unclassified until someone reviews it."}>
          <div className="mb-3 flex flex-wrap items-end gap-3">
            <Select label="Assessment" value={tri ?? ""} onChange={(v) => setTri(v, ["offset"])} options={[["", "All"], ...Object.entries(TRIAGE).filter(([k]) => k !== "no_finding")] as [string, string][]} />
            {address && <button className="btn" onClick={() => setAddress(null, ["offset"])}>Clear address {address}</button>}
            <button className="btn" onClick={() => download(`/runs/${run.id}/detections.csv`, `run_${run.id}_detections.csv`).then(() => setDl(null), setDl)}>Export CSV</button>
            <Link className="btn" to={`/reports?run=${run.id}`}>Create report</Link>
          </div>
          {dl != null && <Problem error={dl} />}
          <Query q={q} what="flagged flows">{(r) => r.total === 0 ? <Empty>No flow matches these filters.</Empty> : <>
            <Table head={["Time", "Source", "Destination", "Port", "Class", "Probability", "Assessment", ...(ev ? ["Actual label"] : []), ""]}>
              {r.items.map((d) => <tr key={d.row}><td>{day(d.timestamp)}</td><td>{d.source_ip}</td><td>{d.destination_ip}</td><td>{d.destination_port}</td><td>{d.predicted_class}</td><td>{pct(d.probability)}</td><td><Mark tone={triageTone(d.triage)}>{TRIAGE[d.triage]}</Mark></td>{ev && <td>{d.true_label}</td>}<td><Link className="text-accent underline" to={`/explain?run=${run.id}&row=${d.row}`}>Explain</Link></td></tr>)}</Table>
            <Pager offset={offset} limit={50} total={r.total} go={(o) => setOff(o || null)} /></>}</Query>
        </Panel></>}
      {c.runs.isSuccess && !run && !pending.length && <Empty>Results appear here after the first run.</Empty>}
    </Page>
  );
}
