import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Bars } from "../components/charts";
import { Empty, Input, Page, Pager, Panel, Query, Select, Table } from "../components/ui";
import { get, query } from "../lib/api";
import { day, int, proto } from "../lib/format";
import { useDatasets, useParam } from "../lib/hooks";

type Flow = { row: number; timestamp: string; source_ip: string; destination_ip: string; destination_port: number; protocol: number; flow_duration: number; total_fwd_packets: number; total_backward_packets: number; total_length_of_fwd_packets: number; total_length_of_bwd_packets: number; label?: string };

export default function Traffic() {
  const ds = useDatasets(), ready = (ds.data ?? []).filter((d) => d.status === "ready");
  const [id, setId] = useParam("dataset"), [address, setAddress] = useParam("address"), [port, setPort] = useParam("port"), [protocol, setProtocol] = useParam("protocol"), [off, setOff] = useParam("offset");
  const [a, setA] = useState(address ?? ""), [p, setP] = useState(port ?? "");
  const d = ready.find((x) => String(x.id) === id) ?? ready[0], offset = Number(off ?? 0);
  const q = useQuery({ queryKey: ["flows", d?.id, address, port, protocol, offset], enabled: !!d, placeholderData: (x) => x, queryFn: () => get<{ total: number; items: Flow[] }>(`/datasets/${d!.id}/flows${query({ address, port, protocol, offset, limit: 50 })}`) });
  return (
    <Page title="Traffic explorer" intro="Browse cleaned flow records before or after detection." actions={d && <Select label="Dataset" value={d.id} onChange={(v) => setId(v, ["offset", "address", "port"])} options={ready.map((x) => [x.id, `${x.name} v${x.version}`])} />}>
      <Query q={ds} what="datasets">{() => !d ? <Empty>No dataset is ready. <Link className="text-accent underline" to="/datasets">Upload and preprocess one</Link>.</Empty> : <>
        <Panel title="Busiest destination ports"><Bars data={Object.entries(d.stats.top_ports ?? {}).sort((x, y) => y[1] - x[1]).map(([name, value]) => ({ name: `Port ${name}`, value }))} /></Panel>
        <Panel title="Flows">
          <form className="mb-4 flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); setAddress(a.trim(), ["offset"]); setPort(p); }}>
            <Input label="Address" value={a} maxLength={64} onChange={(e) => setA(e.target.value)} /><Input label="Destination port" type="number" min={0} max={65535} value={p} onChange={(e) => setP(e.target.value)} />
            <Select label="Protocol" value={protocol ?? ""} onChange={(v) => setProtocol(v, ["offset"])} options={[["", "All"], [6, "TCP"], [17, "UDP"], [0, "Other"]]} />
            <button className="btn">Apply filters</button>
          </form>
          <Query q={q} what="flows">{(r) => <><Table head={["Time", "Source", "Destination", "Port", "Protocol", "Duration", "Packets out / in", "Bytes out / in", ...(d.has_labels ? ["Label"] : [])]}>
            {r.items.map((f) => <tr key={f.row}><td>{day(f.timestamp)}</td><td>{f.source_ip}</td><td>{f.destination_ip}</td><td>{f.destination_port}</td><td>{proto(f.protocol)}</td><td>{(f.flow_duration / 1e6).toFixed(3)} s</td><td>{int(f.total_fwd_packets)} / {int(f.total_backward_packets)}</td><td>{int(f.total_length_of_fwd_packets)} / {int(f.total_length_of_bwd_packets)}</td>{d.has_labels && <td>{f.label}</td>}</tr>)}</Table>
            <Pager offset={offset} limit={50} total={r.total} go={(o) => setOff(o || null)} /></>}</Query>
        </Panel></>}</Query>
    </Page>
  );
}
