import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { RunGate, RunSelect } from "../components/RunPicker";
import { Empty, Input, Page, Panel, Problem, Query, Table } from "../components/ui";
import { download, get, send } from "../lib/api";
import { day } from "../lib/format";
import { useRunChoice } from "../lib/hooks";

type Report = { id: number; run_id: number; title: string; created_at: string };
export default function Reports() {
  const c = useRunChoice(), qc = useQueryClient(), q = useQuery({ queryKey: ["reports"], queryFn: () => get<Report[]>("/reports") }), [title, setTitle] = useState(""), [err, setErr] = useState<unknown>(null);
  const make = useMutation({ mutationFn: () => send("POST", "/reports", { run_id: c.run!.id, title }), onSuccess: () => { setTitle(""); qc.invalidateQueries({ queryKey: ["reports"] }); } });
  const save = (r: Report, f: string) => download(`/reports/${r.id}/export?format=${f}`, `graphguard_report_${r.id}.${f}`).then(() => setErr(null), setErr);
  return (
    <Page title="Reports" intro="A report freezes one run: its provenance, results, measured quality and highest-scoring flows.">
      <RunGate c={c}><Panel title="Create a report"><form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); make.mutate(); }}><RunSelect c={c} /><Input label="Title" required maxLength={200} value={title} onChange={(e) => setTitle(e.target.value)} /><button className="btn btn-main" disabled={make.isPending}>Create report</button></form>{make.isError && <div className="mt-3"><Problem error={make.error} /></div>}</Panel></RunGate>
      {err != null && <Problem error={err} />}
      <Query q={q} what="reports">{(rs) => rs.length ? <Panel title="Saved reports"><Table head={["Title", "Run", "Created", "Download"]}>{rs.map((r) => <tr key={r.id}><td>{r.title}</td><td>{r.run_id}</td><td>{day(r.created_at)}</td><td className="flex gap-2"><button className="btn" onClick={() => save(r, "html")}>HTML</button><button className="btn" onClick={() => save(r, "json")}>JSON</button></td></tr>)}</Table></Panel> : <Empty>No reports yet.</Empty>}</Query>
    </Page>
  );
}
