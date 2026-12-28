/** Typed API client. All data shown in the interface comes from these calls. */
export type Validation = { valid?: boolean; missing?: string[]; problem?: string; column_count?: number; has_label?: boolean };
export type Dataset = {
  id: number; name: string; version: number; filename: string; sha256: string; size_bytes: number;
  status: "uploaded" | "processing" | "ready" | "invalid"; rows: number | null; has_labels: boolean; validation: Validation;
  stats: { cleaning?: Record<string, number>; windows?: number; sources?: number; destinations?: number; start?: string; end?: string;
    protocols?: Record<string, number>; labels?: Record<string, number>; timeline?: { t: string; flows: number }[]; top_ports?: Record<string, number> };
  created_at: string;
};
export type Model = {
  id: number; name: string; version: number; kind: string; task: string; artifact: string; artifact_sha256: string; active: boolean; created_at: string;
  meta: { classes: string[]; threshold: number; protocol?: string; seed?: number; trained_at?: string; n_train?: number; dataset_sha256?: string;
    params?: Record<string, unknown>; metrics?: Record<string, number | null> };
};
export type Evaluation = { precision: number; recall: number; macro_f1: number; pr_auc: number | null; fpr: number; fnr: number; confusion: number[][]; accuracy: number };
export type Point = { t: string; flows: number; malicious: number; anomalies: number };
export type Summary = {
  flows: number; malicious: number; anomalies: number; classes: Record<string, number>; triage: Record<string, number>; timeline: Point[];
  top_sources: { address: string; flows: number }[]; top_targets: { address: string; flows: number }[]; evaluation?: Evaluation;
  triage_with_labels?: Record<string, number>; stored_records: number; flagged_total: number; anomaly_evaluation?: { recall: number | null; fpr: number | null };
};
export type Run = {
  id: number; dataset_id: number; model_id: number; status: "queued" | "running" | "completed" | "failed"; threshold: number;
  provenance: Record<string, string | number>; summary: Summary; error: string | null; created_at: string; dataset_name: string; model_name: string;
};
export type Detection = {
  row: number; timestamp: string; source_ip: string; destination_ip: string; destination_port: number; protocol: number; score: number; probability: number;
  predicted_class: string; triage: string; anomaly: { flag: boolean; isolation_forest: number; statistical: number; graph_structure: number }; true_label: string | null;
};
export type GraphData = {
  nodes: { id: string; flows: number; malicious: number; community: number | null; in_degree: number; out_degree: number }[];
  edges: { source: string; target: string; flows: number; malicious: number; anomalies: number; max_score: number; ports: number }[];
  total_edges: number; stats: Record<string, number>; patterns: Pattern[];
};
export type Pattern = { pattern: string; source: string; target: string | null; detail: string };
export type Contribution = { feature: string; contribution: number; scaled_value: number };
export type NodeFeature = { feature: string; importance: number; value: number };
export type Explanation = {
  method: string; caveat: string; unit?: string; base_value?: number; output?: number; features?: Contribution[];
  nodes?: { address: string; importance: number; is_endpoint: boolean }[]; edges?: { source: string; target: string; importance: number; flows: number }[];
  node_features?: { source: NodeFeature[]; destination: NodeFeature[] }; edge_features?: Contribution[];
  fidelity?: { logit: number; logit_without_top10pct_flows: number; logit_without_random10pct_flows: number };
  subgraph_flows?: number; explained_flows?: number; sampled?: boolean;
  attention?: { receiver: string; sender: string; attention: number; flows: number; uniform_share: number }[];
  flow: { row: number; timestamp: string; source: string; destination: string; destination_port: number; protocol: number; predicted_class: string;
    score: number; probability: number; threshold: number; triage: string; true_label: string | null; features: Record<string, number> };
  structural_reasons: { source: string[]; destination: string[] };
};
export type Stat = { mean: number; min: number; max: number } | null;
export type SummaryRow = {
  task: string; protocol: string; model: string; display: string; seeds: number; macro_f1: Stat; pr_auc: Stat; recall: Stat; precision: Stat; fpr: Stat;
  accuracy: Stat; roc_auc: Stat; train_seconds: number; ms_per_window: number | null; confusion: number[][]; classes: string[];
  history: { train_loss?: number[]; val?: number[] }; attacker_split: Record<string, { recall: number; macro_f1: number; pr_auc: number; fpr: number }> | null;
  family_recall: Record<string, { flows: number; recall: number }>; per_class: Record<string, { precision: number; recall: number; f1: number; support: number }> | null;
};
export type ExperimentRow = {
  id: number; task: string; protocol: string; model: string; display: string; seed: number; params: Record<string, unknown>;
  split: Record<string, { flows: number; attacks: number; scored_flows: number; scored_attacks: number }>; macro_f1: number; pr_auc: number | null;
  fpr: number; recall: number; train_seconds: number;
};
export type User = { id: number; email: string; role: "admin" | "analyst"; created_at: string };

const KEY = "graphguard.token";
let memory: string | null = null;
export const session = {
  get(): string | null { try { return sessionStorage.getItem(KEY) ?? memory; } catch { return memory; } },
  set(token: string | null) {
    memory = token;
    try { if (token) sessionStorage.setItem(KEY, token); else sessionStorage.removeItem(KEY); } catch { /* storage blocked: keep in memory */ }
    window.dispatchEvent(new Event("graphguard-session"));
  },
};

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export async function raw(path: string, init: RequestInit = {}): Promise<Response> {
  const token = session.get();
  let r: Response;
  try {
    r = await fetch(`/api${path}`, { ...init, headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...init.headers } });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    throw new ApiError(0, "The server cannot be reached. Check that the backend is running.");
  }
  if (!r.ok) {
    if (r.status === 401 && token) session.set(null);
    const body = await r.json().catch(() => null);
    const d = body?.detail;
    throw new ApiError(r.status, typeof d === "string" ? d : Array.isArray(d) ? d.map((x: { loc: string[]; msg: string }) => `${x.loc.at(-1)}: ${x.msg}`).join(". ") : `Request failed (${r.status}).`);
  }
  return r;
}
export const get = async <T,>(path: string): Promise<T> => (await raw(path)).json();
export async function send<T>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await raw(path, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  return r.status === 204 ? (undefined as T) : r.json();
}
export async function download(path: string, name: string) {
  const url = URL.createObjectURL(await (await raw(path)).blob());
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const query = (o: Record<string, string | number | null | undefined>) =>
  "?" + new URLSearchParams(Object.entries(o).filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => [k, String(v)])).toString();

/** Server-sent events over fetch, because EventSource cannot send an Authorization header. */
export async function* events(path: string, signal: AbortSignal): AsyncGenerator<{ event: string; data: any }> {
  const reader = (await raw(path, { signal })).body!.pipeThrough(new TextDecoderStream()).getReader();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buf += value;
    for (let i; (i = buf.indexOf("\n\n")) >= 0; buf = buf.slice(i + 2)) {
      const lines = buf.slice(0, i).split("\n");
      yield { event: lines[0].slice(7), data: JSON.parse(lines[1].slice(6)) };
    }
  }
}
