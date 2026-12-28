import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Page, Panel, Problem, Query, Select, Table } from "../components/ui";
import { get, send, type ExperimentRow } from "../lib/api";
import { dec, int, pct, PROTOCOLS } from "../lib/format";
import { useMe } from "../lib/hooks";

export default function Experiments() {
  const q = useQuery({ queryKey: ["experiments"], queryFn: () => get<ExperimentRow[]>("/experiments") }), me = useMe(), qc = useQueryClient(), [p, setP] = useState(""), [open, setOpen] = useState<number | null>(null);
  const imp = useMutation({ mutationFn: () => send<{ imported: number }>("POST", "/experiments/import"), onSuccess: () => qc.invalidateQueries() });
  return (
    <Page title="Experiments" intro="The full record behind the research study: one row per model, test condition and random seed." actions={me.data?.role === "admin" && <button className="btn" disabled={imp.isPending} onClick={() => imp.mutate()}>Import results from disk</button>}>
      {imp.isError && <Problem error={imp.error} />}{imp.isSuccess && <p role="status" className="text-ok-ink">Imported {imp.data.imported} results.</p>}
      <Query q={q} what="experiments">{(all) => { const rows = all.filter((r) => !p || r.protocol === p), d = all.find((r) => r.id === open); return <>
        <Panel title="How each test condition splits the data" note="Counts are flows, then attacks. Scored flows exclude near-duplicates of earlier partitions."><Table head={["Test condition", "Train", "Validation", "Test", "Scored test"]}>
          {[...new Map(all.filter((r) => r.split && r.seed === 0 && r.task === "binary").map((r) => [r.protocol, r])).values()].map((r) => <tr key={r.protocol}><td>{PROTOCOLS[r.protocol] ?? r.protocol}</td>{(["train", "val", "test"] as const).map((k) => <td key={k}>{int(r.split![k].flows)} / {int(r.split![k].attacks)}</td>)}<td>{int(r.split!.test.scored_flows)} / {int(r.split!.test.scored_attacks)}</td></tr>)}</Table></Panel>
        <Panel title={`${rows.length} runs`}><div className="mb-3"><Select label="Test condition" value={p} onChange={setP} options={[["", "All"], ...[...new Set(all.map((r) => r.protocol))].map((x) => [x, PROTOCOLS[x] ?? x] as [string, string])]} /></div>
          {d && <pre className="mb-4 overflow-x-auto rounded-[5px] bg-bg p-3">{`${d.display}, ${PROTOCOLS[d.protocol]}, seed ${d.seed}\n${JSON.stringify(d.params, null, 1)}`}</pre>}
          <Table head={["Model", "Task", "Test condition", "Seed", "Macro F1", "PR-AUC", "Recall", "False positives", "Training", ""]}>{rows.map((r) => <tr key={r.id}><td>{r.display}</td><td>{r.task}</td><td>{PROTOCOLS[r.protocol] ?? r.protocol}</td><td>{r.seed}</td><td>{dec(r.macro_f1)}</td><td>{dec(r.pr_auc)}</td><td>{pct(r.recall)}</td><td>{pct(r.fpr, 2)}</td><td>{r.train_seconds.toFixed(1)} s</td><td><button className="text-accent underline" onClick={() => setOpen(open === r.id ? null : r.id)}>{open === r.id ? "Hide" : "Parameters"}</button></td></tr>)}</Table></Panel>
      </>; }}</Query>
    </Page>
  );
}
