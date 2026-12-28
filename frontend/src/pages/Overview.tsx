import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Bars, MinuteStrip } from "../components/charts";
import { Empty, Facts, Page, Panel, Query, Table } from "../components/ui";
import { get, type Point } from "../lib/api";
import { useRuns } from "../lib/hooks";
import { COLORS, day, int, pct } from "../lib/format";

type Overview = { datasets: number; models: number; runs: number; experiments: number; flows_analysed: number; malicious: number; anomalies: number; classes: Record<string, number>;
  latest: null | { run_id: number; dataset: string; model: string; timeline: Point[]; top_sources: { address: string; flows: number }[]; top_targets: { address: string; flows: number }[]; malicious: number; flows: number; anomalies: number } };

export default function OverviewPage() {
  const q = useQuery({ queryKey: ["overview"], queryFn: () => get<Overview>("/analytics/overview") }), runs = useRuns();
  return (
    <Page title="Overview" intro="What the platform has analysed so far, starting with the latest detection run.">
      <Query q={q} what="overview">{(d) => <>
        {d.latest ? <>
          <Panel title={`${int(d.latest.malicious)} of ${int(d.latest.flows)} flows look malicious`} note={`Run ${d.latest.run_id}: ${d.latest.model} on ${d.latest.dataset}. ${int(d.latest.anomalies)} flows are anomalous, which is not the same as malicious.`}>
            <MinuteStrip points={d.latest.timeline} height={130} />
            <div className="mt-4 flex flex-wrap gap-3"><Link className="btn" to={`/detections?run=${d.latest.run_id}`}>Review flagged flows</Link><Link className="btn" to={`/graph?run=${d.latest.run_id}`}>Open network graph</Link></div>
          </Panel>
          {d.latest.malicious > 0 && <div className="grid gap-5 lg:grid-cols-2">
            <Panel title="Sources of flagged flows"><Bars data={d.latest.top_sources.map((s) => ({ name: s.address, value: s.flows }))} color={COLORS[1]} /></Panel>
            <Panel title="Targets of flagged flows"><Bars data={d.latest.top_targets.map((s) => ({ name: s.address, value: s.flows }))} color={COLORS[1]} /></Panel>
          </div>}
        </> : <Empty>Nothing has been analysed yet. <Link className="text-accent underline" to="/datasets">Upload a flow dataset</Link> to start.</Empty>}
        <Panel title="All work in this installation"><Facts items={[["Datasets", int(d.datasets)], ["Active models", int(d.models)], ["Completed runs", int(d.runs)], ["Flows analysed", int(d.flows_analysed)], ["Classified malicious", int(d.malicious)], ["Recorded experiments", int(d.experiments)]]} /></Panel>
        {!!runs.data?.length && <Panel title="Recent runs"><Table head={["Run", "Model", "Dataset", "Started", "Flows", "Malicious", "Status"]}>
          {runs.data.slice(0, 8).map((r) => <tr key={r.id}><td>{r.status === "completed" ? <Link className="text-accent underline" to={`/detections?run=${r.id}`}>Run {r.id}</Link> : `Run ${r.id}`}</td><td>{r.model_name}</td><td>{r.dataset_name}</td><td>{day(r.created_at)}</td><td>{int(r.summary.flows)}</td><td>{r.summary.flows ? pct(r.summary.malicious / r.summary.flows) : "n/a"}</td><td>{r.status}</td></tr>)}</Table></Panel>}
      </>}</Query>
    </Page>
  );
}
