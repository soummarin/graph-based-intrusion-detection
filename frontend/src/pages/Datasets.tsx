import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Bars, MinuteStrip } from "../components/charts";
import { Empty, Facts, Input, Mark, Page, Panel, Problem, Query } from "../components/ui";
import { raw, send, type Dataset } from "../lib/api";
import { bytes, day, int, words } from "../lib/format";
import { useDatasets } from "../lib/hooks";

const TONE = { ready: "ok", invalid: "threat", processing: "info", uploaded: "idle" } as const;

function Item({ d }: { d: Dataset }) {
  const qc = useQueryClient(), [confirm, setConfirm] = useState(false), refresh = () => qc.invalidateQueries();
  const prep = useMutation({ mutationFn: () => send("POST", `/datasets/${d.id}/preprocess`), onSuccess: refresh });
  const del = useMutation({ mutationFn: () => send("DELETE", `/datasets/${d.id}`), onSuccess: refresh });
  const s = d.stats;
  return (
    <Panel title={`${d.name} v${d.version}`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p><Mark tone={TONE[d.status]}>{words(d.status)}</Mark><span className="ml-4 text-muted">{d.filename}, {bytes(d.size_bytes)}, uploaded {day(d.created_at)}</span></p>
        <div className="flex gap-2">
          {d.status === "uploaded" && <button className="btn btn-main" onClick={() => prep.mutate()} disabled={prep.isPending}>Preprocess</button>}
          {d.status === "ready" && <><Link className="btn" to={`/traffic?dataset=${d.id}`}>Explore flows</Link><Link className="btn" to={`/detections?dataset=${d.id}`}>Run detection</Link></>}
          {confirm ? <><button className="btn !border-threat" onClick={() => del.mutate()}>Delete dataset and its runs</button><button className="btn" onClick={() => setConfirm(false)}>Keep</button></>
            : <button className="btn" onClick={() => setConfirm(true)} disabled={d.status === "processing"}>Delete</button>}
        </div>
      </div>
      {d.validation.problem && <p role="alert" className="mt-3 text-threat-ink">{d.validation.problem}</p>}
      {(prep.isError || del.isError) && <div className="mt-3"><Problem error={prep.error ?? del.error} /></div>}
      {d.status === "uploaded" && <p className="mt-3 text-muted">The {d.validation.column_count} columns match the CICFlowMeter schema. {d.has_labels ? "Labels are present, so detection quality can be measured." : "There are no labels, so results cannot be scored."}</p>}
      {d.status === "ready" && s.cleaning && <div className="mt-4 grid gap-5">
        <Facts items={[["Flows", int(d.rows)], ["Minutes", int(s.windows)], ["Sources", int(s.sources)], ["Destinations", int(s.destinations)], ["First flow", day(s.start!)], ["Last flow", day(s.end!)]]} />
        <MinuteStrip points={s.timeline!.map((t) => ({ ...t, malicious: 0, anomalies: 0 }))} height={56} />
        <details><summary className="cursor-pointer text-accent">Cleaning log, labels and checksum</summary>
          <div className="mt-3 grid gap-5 lg:grid-cols-2"><dl>{Object.entries(s.cleaning).map(([k, v]) => <div key={k} className="flex justify-between gap-4 border-t border-line py-1"><dt className="text-muted">{words(k)}</dt><dd>{int(v)}</dd></div>)}</dl>
            <div>{Object.keys(s.labels ?? {}).length > 0 && <Bars data={Object.entries(s.labels!).map(([name, value]) => ({ name, value }))} />}</div></div>
          <p className="mt-3 break-all text-muted">SHA-256 {d.sha256}</p></details>
      </div>}
    </Panel>
  );
}

export default function Datasets() {
  const q = useDatasets(), qc = useQueryClient(), file = useRef<HTMLInputElement>(null), [name, setName] = useState(""), [picked, setPicked] = useState<File | null>(null);
  const up = useMutation({
    mutationFn: async () => { const f = new FormData(); f.append("file", picked!); f.append("name", name); return (await raw("/datasets", { method: "POST", body: f })).json(); },
    onSuccess: () => { setPicked(null); setName(""); if (file.current) file.current.value = ""; qc.invalidateQueries({ queryKey: ["datasets"] }); },
  });
  return (
    <Page title="Datasets" intro="Upload offline flow records exported by CICFlowMeter. Uploading under an existing name creates a new version.">
      <Panel title="Upload a dataset">
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); up.mutate(); }}>
          <Input label="CSV file" type="file" accept=".csv" required ref={file} onChange={(e) => { const f = e.target.files?.[0] ?? null; setPicked(f); if (f && !name) setName(f.name.replace(/\.csv$/i, "")); }} />
          <Input label="Name" required maxLength={200} value={name} onChange={(e) => setName(e.target.value)} />
          <button className="btn btn-main" disabled={!picked || up.isPending}>{up.isPending ? "Uploading…" : "Upload"}</button>
        </form>
        {up.isError && <div className="mt-3"><Problem error={up.error} /></div>}
      </Panel>
      <Query q={q} what="datasets">{(d) => d.length ? <>{d.map((x) => <Item key={x.id} d={x} />)}</> : <Empty>No datasets yet. A ready-made sample of held-out CIC-IDS2017 flows is in datasets/demo.</Empty>}</Query>
    </Page>
  );
}
