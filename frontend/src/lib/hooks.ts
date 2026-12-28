import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { get, type Dataset, type Model, type Run, type SummaryRow, type User } from "./api";

const busy = (s: string) => s === "processing" || s === "queued" || s === "running";
export const useDatasets = () => useQuery({ queryKey: ["datasets"], queryFn: () => get<Dataset[]>("/datasets"), refetchInterval: (q) => (q.state.data?.some((d) => busy(d.status)) ? 1000 : false) });
export const useModels = () => useQuery({ queryKey: ["models"], queryFn: () => get<Model[]>("/models") });
export const useRuns = () => useQuery({ queryKey: ["runs"], queryFn: () => get<Run[]>("/runs"), refetchInterval: (q) => (q.state.data?.some((d) => busy(d.status)) ? 1000 : false) });
export const useMe = () => useQuery({ queryKey: ["me"], queryFn: () => get<User>("/auth/me") });
export const useSummary = () => useQuery({ queryKey: ["summary"], queryFn: () => get<SummaryRow[]>("/experiments/summary") });
export const useSettings = () => useQuery({ queryKey: ["settings"], queryFn: () => get<{ default_model_id: number | null; replay_seconds_per_window: number; limits: Record<string, number> }>("/settings") });

/** Read and write filters in the URL, so every view can be linked and reloaded. */
export function useParam(key: string): [string | null, (v: string | number | null, clear?: string[]) => void] {
  const [p, set] = useSearchParams();
  return [p.get(key), (v, clear = []) => set((prev) => { const n = new URLSearchParams(prev); clear.forEach((c) => n.delete(c)); if (v === null || v === "") n.delete(key); else n.set(key, String(v)); return n; }, { replace: true })];
}
/** The selected completed run: from the URL, or the newest one. */
export function useRunChoice() {
  const runs = useRuns();
  const [param, set] = useParam("run");
  const done = (runs.data ?? []).filter((r) => r.status === "completed");
  const run = done.find((r) => String(r.id) === param) ?? done[0];
  return { runs, done, run, choose: (id: string) => set(id, ["window", "address", "row", "offset", "method"]) };
}
