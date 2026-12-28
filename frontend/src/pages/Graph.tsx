import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { MinuteStrip } from "../components/charts";
import { NetworkGraph } from "../components/NetworkGraph";
import { RunGate, RunSelect } from "../components/RunPicker";
import { Empty, Facts, Mark, Page, Panel, Query, Table } from "../components/ui";
import { get, query, type GraphData, type Point } from "../lib/api";
import { clock, dec, int, pct, words } from "../lib/format";
import { useParam, useRunChoice } from "../lib/hooks";

type W = Point & { window: number };
export default function Graph() {
  const c = useRunChoice(), id = c.run?.id, [win, setWin] = useParam("window"), [address, setAddress] = useParam("address"), [sel, setSel] = useState<string | null>(null);
  const ws = useQuery({ queryKey: ["windows", id], enabled: !!id, queryFn: () => get<W[]>(`/runs/${id}/windows`) });
  const worst = useMemo(() => ws.data?.reduce((a, b) => (b.malicious > a.malicious ? b : a)), [ws.data]);
  const window = win ? Number(win) : worst?.window, at = ws.data?.find((w) => w.window === window);
  const q = useQuery({ queryKey: ["graph", id, window, address], enabled: !!id && window != null, placeholderData: (x) => x, queryFn: () => get<GraphData>(`/runs/${id}/graph${query({ window, address, limit: 150 })}`) });
  const view = useMemo(() => q.data && {
    nodes: q.data.nodes.map((n) => ({ id: n.id, size: 10 + 5 * Math.log2(1 + n.in_degree + n.out_degree), tone: n.malicious ? "threat" as const : "benign" as const, label: n.in_degree + n.out_degree > 14 })),
    edges: q.data.edges.map((e) => ({ source: e.source, target: e.target, width: 1 + Math.log10(e.flows) * 2, tone: e.malicious ? "threat" as const : e.anomalies ? "anomaly" as const : "benign" as const })),
  }, [q.data]);
  const node = q.data?.nodes.find((n) => n.id === sel);
  return (
    <Page title="Network graph" intro="Each node is an address and each arrow is the traffic between two addresses during one minute, the same graph the models see." actions={<RunSelect c={c} />}>
      <RunGate c={c}><Query q={ws} what="time windows">{(w) => <>
        <Panel title="Choose a minute"><MinuteStrip points={w} selected={window} onSelect={(x) => { setWin(x, ["address"]); setSel(null); }} /></Panel>
        <Query q={q} what="graph">{(g) => <>
          <Panel title={at ? `Traffic at ${clock(at.t)}` : "Traffic"} note={<>{int(at?.flows)} flows, {int(at?.malicious)} predicted malicious. {g.total_edges > g.edges.length && `Showing ${g.edges.length} of ${int(g.total_edges)} connections, suspicious ones first.`}</>}>
            {address && <button className="btn mb-3" onClick={() => setAddress(null)}>Show all addresses, not only {address}</button>}
            {g.nodes.length && view ? <div className="grid gap-5 lg:grid-cols-[1fr_250px]">
              <NetworkGraph {...view} onNode={setSel} label={`Network graph with ${g.nodes.length} addresses and ${g.edges.length} connections`} />
              <div aria-live="polite">{node ? <div className="grid gap-3"><h2 className="break-all">{node.id}</h2><Facts items={[["Flows", int(node.flows)], ["Malicious", int(node.malicious)], ["Destinations", int(node.out_degree)], ["Sources", int(node.in_degree)], ["Community", node.community ?? "n/a"]]} />
                <button className="btn" onClick={() => setAddress(node.id)}>Show only this address</button><Link className="btn text-center" to={`/detections?run=${id}&address=${encodeURIComponent(node.id)}`}>Flagged flows</Link></div>
                : <p className="text-muted">Select an address to inspect it. Drag to move, scroll to zoom.</p>}
                <div className="mt-5 grid gap-1 text-muted"><Mark tone="threat">Has malicious flows</Mark><Mark tone="anomaly">Anomalous only</Mark><Mark tone="info">Benign</Mark></div></div>
            </div> : <Empty>This address has no traffic in this minute.</Empty>}
          </Panel>
          <Panel title="Graph statistics for this minute"><Facts items={Object.entries(g.stats).map(([k, v]) => [words(k), Number.isInteger(v) ? int(v) : dec(v, 4)])} /></Panel>
          <Panel title="Structural patterns" note="Rule-based descriptions of shape. They are leads to check, not verdicts.">
            {g.patterns.length ? <Table head={["Pattern", "Source", "Target", "Detail"]}>{g.patterns.map((p, i) => <tr key={i}><td>{words(p.pattern)}</td><td>{p.source}</td><td>{p.target ?? "Many"}</td><td>{p.detail}</td></tr>)}</Table> : <p className="text-muted">No scan, flood or fan-out pattern in this minute.</p>}</Panel>
          <Panel title="Connections in this view"><Table head={["Source", "Destination", "Flows", "Malicious", "Anomalous", "Ports", "Highest score"]}>{g.edges.slice(0, 40).map((e) => <tr key={e.source + e.target}><td>{e.source}</td><td>{e.target}</td><td>{int(e.flows)}</td><td>{int(e.malicious)}</td><td>{int(e.anomalies)}</td><td>{int(e.ports)}</td><td>{pct(e.max_score)}</td></tr>)}</Table></Panel>
        </>}</Query></>}</Query></RunGate>
    </Page>
  );
}
