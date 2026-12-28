import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Facts, Input, Page, Panel, Problem, Query, Select, Table } from "../components/ui";
import { get, send, type User } from "../lib/api";
import { day, int, words } from "../lib/format";
import { useMe, useModels, useSettings } from "../lib/hooks";

type Log = { id: number; at: string; user: string | null; action: string; target: string };
const Done = ({ children }: { children: string }) => <p role="status" className="mt-3 text-ok-ink">{children}</p>;

function Password() {
  const [a, setA] = useState(""), [b, setB] = useState(""), m = useMutation({ mutationFn: () => send("POST", "/auth/password", { current: a, new: b }), onSuccess: () => { setA(""); setB(""); } });
  return <Panel title="Change your password"><form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}><Input label="Current password" type="password" autoComplete="current-password" required value={a} onChange={(e) => setA(e.target.value)} /><Input label="New password, at least 10 characters" type="password" autoComplete="new-password" minLength={10} required value={b} onChange={(e) => setB(e.target.value)} /><button className="btn">Change password</button></form>{m.isError && <div className="mt-3"><Problem error={m.error} /></div>}{m.isSuccess && <Done>Password changed.</Done>}</Panel>;
}
function Admin() {
  const qc = useQueryClient(), models = useModels(), s = useSettings(), users = useQuery({ queryKey: ["users"], queryFn: () => get<User[]>("/auth/users") }), log = useQuery({ queryKey: ["audit"], queryFn: () => get<Log[]>("/audit?limit=50") });
  const [email, setEmail] = useState(""), [pw, setPw] = useState(""), [role, setRole] = useState("analyst");
  const set = useMutation({ mutationFn: (b: object) => send("PUT", "/settings", b), onSuccess: () => qc.invalidateQueries({ queryKey: ["settings"] }) });
  const add = useMutation({ mutationFn: () => send("POST", "/auth/users", { email, password: pw, role }), onSuccess: () => { setEmail(""); setPw(""); qc.invalidateQueries({ queryKey: ["users"] }); } });
  return <>
    <Panel title="Defaults"><div className="flex flex-wrap gap-3"><Select label="Default model" value={s.data?.default_model_id ?? ""} onChange={(v) => v && set.mutate({ default_model_id: Number(v) })} options={[["", "GraphSAGE"], ...(models.data ?? []).filter((m) => m.active).map((m) => [m.id, `${m.name} v${m.version}`] as [number, string])]} />
      <Select label="Default replay pause" value={s.data?.replay_seconds_per_window ?? 1} onChange={(v) => set.mutate({ replay_seconds_per_window: Number(v) })} options={[[0.2, "0.2 seconds"], [0.5, "0.5 seconds"], [1, "1 second"], [3, "3 seconds"]]} /></div>{set.isError && <Problem error={set.error} />}{set.isSuccess && <Done>Settings saved.</Done>}</Panel>
    <Panel title="Accounts"><Query q={users} what="accounts">{(u) => <Table head={["Email", "Role", "Created"]}>{u.map((x) => <tr key={x.id}><td>{x.email}</td><td>{x.role}</td><td>{day(x.created_at)}</td></tr>)}</Table>}</Query>
      <form className="mt-4 flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}><Input label="Email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /><Input label="Initial password" type="password" autoComplete="new-password" minLength={10} required value={pw} onChange={(e) => setPw(e.target.value)} /><Select label="Role" value={role} onChange={setRole} options={[["analyst", "Analyst"], ["admin", "Administrator"]]} /><button className="btn">Add account</button></form>{add.isError && <div className="mt-3"><Problem error={add.error} /></div>}</Panel>
    <Panel title="Audit log" note="The 50 most recent actions."><Query q={log} what="audit log">{(l) => <Table head={["Time", "Account", "Action", "Target"]}>{l.map((x) => <tr key={x.id}><td>{day(x.at)}</td><td>{x.user ?? "Unknown"}</td><td>{words(x.action)}</td><td>{x.target}</td></tr>)}</Table>}</Query></Panel></>;
}
export default function Settings() {
  const me = useMe(), s = useSettings();
  return <Page title="Settings"><Query q={s} what="settings">{(d) => <Panel title="Limits" note="Set by environment variables on the server."><Facts items={[["Largest upload", `${d.limits.max_upload_mb} MB`], ["Most rows per file", int(d.limits.max_rows)], ["Flagged flows stored per run", int(d.limits.max_flagged_records)], ["Graph window", `${d.limits.window_seconds} seconds`]]} /></Panel>}</Query><Password />{me.data?.role === "admin" && <Admin />}</Page>;
}
