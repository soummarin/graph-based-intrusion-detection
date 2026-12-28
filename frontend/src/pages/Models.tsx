import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Facts, Input, Mark, Page, Panel, Problem, Query, Table } from "../components/ui";
import { send, type Model } from "../lib/api";
import { day, dec, int, pct, PROTOCOLS } from "../lib/format";
import { useMe, useModels } from "../lib/hooks";

export default function Models() {
  const q = useModels(), me = useMe(), qc = useQueryClient(), admin = me.data?.role === "admin", [open, setOpen] = useState<number | null>(null), [artifact, setArtifact] = useState("");
  const refresh = () => qc.invalidateQueries({ queryKey: ["models"] });
  const toggle = useMutation({ mutationFn: (m: Model) => send("PATCH", `/models/${m.id}`, { active: !m.active }), onSuccess: refresh });
  const reg = useMutation({ mutationFn: () => send("POST", "/models", { artifact }), onSuccess: () => { setArtifact(""); refresh(); } });
  return (
    <Page title="Model registry" intro="Every trained detector, with its provenance and integrity hash. Scores come from the later-in-time test.">
      {toggle.isError && <Problem error={toggle.error} />}
      <Query q={q} what="models">{(ms) => { const d = ms.find((m) => m.id === open); return <>
        <Panel><Table head={["Model", "Version", "Task", "Macro F1", "PR-AUC", "Threshold", "Status", "", ""]}>
          {ms.map((m) => <tr key={m.id}><td>{m.name}</td><td>v{m.version}</td><td>{m.task}</td><td>{dec(m.meta.metrics?.macro_f1)}</td><td>{dec(m.meta.metrics?.pr_auc)}</td><td>{dec(m.meta.threshold)}</td><td><Mark tone={m.active ? "ok" : "idle"}>{m.active ? "Active" : "Inactive"}</Mark></td>
            <td><button className="text-accent underline" aria-expanded={open === m.id} onClick={() => setOpen(open === m.id ? null : m.id)}>{open === m.id ? "Hide details" : "Details"}</button></td>
            <td>{admin && <button className="btn" disabled={toggle.isPending} onClick={() => toggle.mutate(m)}>{m.active ? "Deactivate" : "Activate"}</button>}</td></tr>)}</Table></Panel>
        {d && <Panel title={`${d.name} v${d.version}`}><Facts items={[["Classes", d.meta.classes.join(", ")], ["Trained on", `${int(d.meta.n_train)} flows`], ["Protocol", PROTOCOLS[d.meta.protocol ?? ""] ?? "n/a"], ["Seed", d.meta.seed ?? "n/a"], ["Trained at", day(d.meta.trained_at ?? "n/a")], ["False positive rate", pct(d.meta.metrics?.fpr, 2)], ["Recall", pct(d.meta.metrics?.recall)]]} />
          <dl className="mt-4 grid gap-1 break-all text-muted"><div>Parameters: {JSON.stringify(d.meta.params)}</div><div>Model SHA-256: {d.artifact_sha256}</div><div>Training data SHA-256: {d.meta.dataset_sha256}</div></dl></Panel>}
      </>; }}</Query>
      {admin && <Panel title="Register a model" note="Enter the name of a folder inside artifacts/ on the server. Model files cannot be uploaded here, because a model file from an unknown source can be dangerous to load.">
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); reg.mutate(); }}><Input label="Artifact folder" required pattern="[A-Za-z0-9_\-]+" value={artifact} onChange={(e) => setArtifact(e.target.value)} /><button className="btn">Register model</button></form>
        {reg.isError && <div className="mt-3"><Problem error={reg.error} /></div>}{reg.isSuccess && <p role="status" className="mt-3 text-ok-ink">Model registered.</p>}</Panel>}
    </Page>
  );
}
