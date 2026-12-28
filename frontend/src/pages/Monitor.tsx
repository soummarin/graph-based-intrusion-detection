import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { MinuteStrip } from "../components/charts";
import { Empty, Facts, Page, Panel, Problem, Select, Table } from "../components/ui";
import { events, query } from "../lib/api";
import { clock, int, pct } from "../lib/format";
import { useDatasets, useModels, useSettings } from "../lib/hooks";

type Tick = { index: number; t: string; flows: number; malicious: number; anomalies: number; inference_ms: number; alerts: { source: string; destination: string; port: number; class: string; probability: number }[] };
export default function Monitor() {
  const ds = useDatasets(), ms = useModels(), st = useSettings(), ready = (ds.data ?? []).filter((d) => d.status === "ready"), active = (ms.data ?? []).filter((m) => m.active);
  const [d, setD] = useState(""), [m, setM] = useState(""), [speed, setSpeed] = useState(""), [ticks, setTicks] = useState<Tick[]>([]), [total, setTotal] = useState(0), [state, setState] = useState<"idle" | "running" | "done" | "stopped">("idle"), [error, setError] = useState<unknown>(null);
  const ctl = useRef<AbortController | null>(null);
  useEffect(() => () => ctl.current?.abort(), []);
  const dataset = d || String(ready[0]?.id ?? ""), model = m || String((active.find((x) => x.kind === "sage" && x.task === "binary") ?? active[0])?.id ?? ""), pace = speed || String(st.data?.replay_seconds_per_window ?? 1);
  async function start() {
    const c = (ctl.current = new AbortController());
    setTicks([]); setError(null); setState("running");
    try {
      for await (const e of events(`/stream/replay${query({ dataset_id: dataset, model_id: model, speed: pace })}`, c.signal)) {
        if (e.event === "start") setTotal(e.data.windows);
        if (e.event === "window") setTicks((x) => [...x, e.data]);
        if (e.event === "end") setState("done");
      }
    } catch (err) { if ((err as Error).name !== "AbortError") { setError(err); setState("stopped"); } }
  }
  const last = ticks.at(-1), alerts = ticks.flatMap((t) => t.alerts.map((a) => ({ ...a, t: t.t }))).reverse().slice(0, 30), sum = (k: "flows" | "malicious" | "anomalies") => ticks.reduce((a, t) => a + t[k], 0);
  const paces: [string, string][] = [["0.2", "0.2 seconds"], ["0.5", "0.5 seconds"], ["1", "1 second"], ["3", "3 seconds"]];
  if (!paces.some(([v]) => v === pace)) paces.push([pace, `${pace} seconds`]);
  return (
    <Page title="Traffic replay" intro="Simulation. Stored flows are replayed minute by minute and classified as they arrive. This is not a live network feed.">
      {ds.isSuccess && !ready.length ? <Empty>No dataset is ready to replay. <Link className="text-accent underline" to="/datasets">Upload and preprocess one</Link>.</Empty> : <Panel title="Replay settings">
        <div className="flex flex-wrap items-end gap-3"><Select label="Dataset" value={dataset} onChange={setD} disabled={state === "running"} options={ready.map((x) => [x.id, `${x.name} v${x.version}`])} /><Select label="Model" value={model} onChange={setM} disabled={state === "running"} options={active.map((x) => [x.id, `${x.name} v${x.version}`])} /><Select label="Pause between minutes" value={pace} onChange={setSpeed} disabled={state === "running"} options={paces} />
          {state === "running" ? <button className="btn" onClick={() => { ctl.current?.abort(); setState("stopped"); }}>Stop replay</button> : <button className="btn btn-main" disabled={!dataset || !model} onClick={start}>Start replay</button>}</div></Panel>}
      {error != null && <Problem error={error} />}
      {ticks.length > 0 && last && <>
        <Panel title={state === "done" ? "Simulated replay finished" : state === "stopped" ? "Simulated replay stopped" : `Simulated time ${clock(last.t)}`}><Facts items={[["Minutes replayed", `${last.index} of ${total}`], ["Flows", int(sum("flows"))], ["Predicted malicious", int(sum("malicious"))], ["Anomalous", int(sum("anomalies"))], ["Last inference", `${last.inference_ms} ms`]]} /><div className="mt-5"><MinuteStrip points={ticks} height={110} /></div></Panel>
        <Panel title="Latest alerts" note="Up to five highest-scoring flows from each minute.">{alerts.length ? <Table head={["Time", "Source", "Destination", "Port", "Class", "Probability"]}>{alerts.map((a, i) => <tr key={i}><td>{clock(a.t)}</td><td>{a.source}</td><td>{a.destination}</td><td>{a.port}</td><td>{a.class}</td><td>{pct(a.probability)}</td></tr>)}</Table> : <p className="text-muted">No alerts so far.</p>}</Panel></>}
    </Page>
  );
}
