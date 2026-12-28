import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { BrowserRouter } from "react-router-dom";
import { expect, test, vi } from "vitest";

const cy = vi.hoisted(() => vi.fn(() => ({ on: vi.fn(), destroy: vi.fn(), fit: vi.fn() })));
vi.mock("cytoscape", () => ({ default: cy }));
import App from "../App";
import { MinuteStrip } from "../components/charts";
import { events, session } from "../lib/api";
import { View } from "../pages/Explain";

type Routes = Record<string, unknown | ((init?: RequestInit) => Response)>;
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "Content-Type": "application/json" } });
function server(routes: Routes) {
  const f = vi.fn(async (url: string, init?: RequestInit) => {
    const path = url.replace("/api", "").split("?")[0], key = `${init?.method ?? "GET"} ${path}`, r = routes[key] ?? routes[path];
    if (r === undefined) return json({ detail: `unmocked ${key}` }, 404);
    return typeof r === "function" ? (r as (i?: RequestInit) => Response)(init) : json(r);
  });
  vi.stubGlobal("fetch", f);
  return f;
}
function show(path = "/") {
  window.history.replaceState({}, "", path);
  return render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><BrowserRouter><App /></BrowserRouter></QueryClientProvider>);
}
const me = { id: 1, email: "a@b.test", role: "admin", created_at: "2026-01-01T00:00:00" };
const timeline = [{ t: "2017-07-07 15:56:00", flows: 100, malicious: 40, anomalies: 5 }];
const run = { id: 7, dataset_id: 1, model_id: 2, status: "completed", threshold: 0.4, provenance: {}, error: null, created_at: "2026-01-01T10:00:00", dataset_name: "Demo v1", model_name: "GraphSAGE",
  summary: { flows: 100, malicious: 40, anomalies: 5, classes: {}, triage: {}, timeline, top_sources: [], top_targets: [], stored_records: 1, flagged_total: 1 } };
const det = { row: 3, timestamp: "2017-07-07T15:56:00", source_ip: "172.16.0.1", destination_ip: "192.168.10.50", destination_port: 80, protocol: 6, score: 0.99, probability: 0.98, predicted_class: "Malicious", triage: "predicted_malicious", anomaly: {}, true_label: null };
const base = { "/auth/me": me, "/runs": [run], "/datasets": [], "/models": [], "/settings": { default_model_id: null, replay_seconds_per_window: 1, limits: {} } };

test("sign-in shows the server's reason and keeps the form", async () => {
  session.set(null);
  server({ "/auth/setup": { needs_setup: false }, "POST /auth/login": () => json({ detail: "Email or password is incorrect." }, 401) });
  show();
  await userEvent.type(await screen.findByLabelText("Email"), "a@b.test");
  await userEvent.type(screen.getByLabelText("Password"), "wrong");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Email or password is incorrect.");
});

test("an expired session returns to sign-in", async () => {
  server({ "/auth/setup": { needs_setup: false }, "/analytics/overview": () => json({ detail: "expired" }, 401) });
  show();
  expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
});

test("empty and unreachable states tell the user what to do", async () => {
  server({ ...base, "/runs": [] });
  const { unmount } = show("/graph");
  expect(await screen.findByText(/No detection run has finished yet/)).toBeInTheDocument();
  unmount();
  vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("network"); }));
  show("/datasets");
  expect(await screen.findByText(/Check that the backend is running/)).toBeInTheDocument();
});

test("detections come from the API and link to their explanation", async () => {
  const f = server({ ...base, "/runs/7/detections": { total: 1, items: [det] } });
  show("/detections");
  const row = (await screen.findByText("172.16.0.1")).closest("tr")!;
  expect(within(row).getByText("98.0%")).toBeInTheDocument();
  expect(within(row).getByRole("link", { name: "Explain" })).toHaveAttribute("href", "/explain?run=7&row=3");
  await userEvent.selectOptions(screen.getByLabelText("Assessment"), "anomaly_unclassified");
  await waitFor(() => expect(f.mock.calls.some(([u]) => u.includes("triage=anomaly_unclassified"))).toBe(true));
  expect(f.mock.calls.every(([, i]) => (i!.headers as Record<string, string>).Authorization === "Bearer test-token")).toBe(true);
});

test("upload sends the file and shows a rejected schema", async () => {
  let list: unknown[] = [];
  const bad = { id: 1, name: "bad", version: 1, filename: "bad.csv", sha256: "x", size_bytes: 10, status: "invalid", rows: null, has_labels: false, validation: { valid: false, problem: "Required columns are missing: source_ip" }, stats: {}, created_at: "2026-01-01T00:00:00" };
  const f = server({ ...base, "GET /datasets": () => json(list), "POST /datasets": () => { list = [bad]; return json(bad, 201); } });
  show("/datasets");
  await userEvent.upload(await screen.findByLabelText("CSV file"), new File(["a,b"], "bad.csv", { type: "text/csv" }));
  fireEvent.submit(screen.getByRole("button", { name: "Upload" }).closest("form")!);   // jsdom reports a filled file input as invalid; the browser test clicks the button
  expect(await screen.findByText(/source_ip/)).toBeInTheDocument();
  const body = f.mock.calls.find(([, i]) => i?.method === "POST")![1]!.body as FormData;
  expect(body.get("name")).toBe("bad");
});

test("the graph draws exactly the nodes and edges returned by the API", async () => {
  cy.mockClear();
  server({ ...base, "/runs/7/windows": [{ window: 4, ...timeline[0] }], "/runs/7/graph": { nodes: [{ id: "a", flows: 5, malicious: 5, community: 0, in_degree: 0, out_degree: 1 }, { id: "b", flows: 5, malicious: 5, community: 0, in_degree: 1, out_degree: 0 }],
    edges: [{ source: "a", target: "b", flows: 5, malicious: 5, anomalies: 0, max_score: 1, ports: 1 }], total_edges: 1, stats: { nodes: 2 }, patterns: [] } });
  show("/graph");
  expect(await screen.findByRole("img", { name: "Network graph with 2 addresses and 1 connections" })).toBeInTheDocument();
  const { elements } = (cy.mock.calls.at(-1) as unknown as [{ elements: unknown[] }])[0];
  expect(elements).toHaveLength(3);
});

test("an explanation shows measured evidence and its caveat", () => {
  render(<View e={{ method: "SHAP", caveat: "Not causal.", unit: "log-odds", base_value: -1, output: 4, features: [{ feature: "flow_duration", contribution: 5, scaled_value: 1 }],
    flow: { row: 1, timestamp: "2017-07-07 15:56", source: "a", destination: "b", destination_port: 80, protocol: 6, predicted_class: "Malicious", score: 0.9, probability: 0.8, threshold: 0.5, triage: "predicted_malicious", true_label: null, features: {} }, structural_reasons: { source: [], destination: [] } }} />);
  expect(screen.getByText(/80.0% probability of attack/)).toBeInTheDocument();
  expect(screen.getByText("Not causal.")).toBeInTheDocument();
});

test("an explanation that fails its own check says so", () => {
  const flow = { row: 1, timestamp: "2017-07-07 15:56", source: "a", destination: "b", destination_port: 80, protocol: 6, predicted_class: "Malicious", score: 0.9, probability: 0.8, threshold: 0.5, triage: "predicted_malicious", true_label: null, features: {} };
  render(<View e={{ method: "x", caveat: "", edges: [{ source: "a", target: "b", importance: 0.5, flows: 1 }], fidelity: { logit: 5, logit_without_top10pct_flows: 4.99, logit_without_random10pct_flows: 4.5 }, flow, structural_reasons: { source: [], destination: [] } }} />);
  expect(screen.getByText(/^Failed: removing the highlighted flows/)).toBeInTheDocument();
});

test("minutes can be selected and describe themselves", async () => {
  const pick = vi.fn();
  render(<MinuteStrip points={[{ ...timeline[0], window: 4 }]} onSelect={pick} />);
  await userEvent.click(screen.getByRole("button", { name: "15:56, 100 flows, 40 malicious, 5 anomalous" }));
  expect(pick).toHaveBeenCalledWith(4);
});

test("server-sent events survive arbitrary chunk boundaries", async () => {
  const text = 'event: start\ndata: {"simulation": true}\n\nevent: end\ndata: {}\n\n';
  vi.stubGlobal("fetch", vi.fn(async () => new Response(new ReadableStream({ start(c) { for (const ch of text) c.enqueue(new TextEncoder().encode(ch)); c.close(); } }))));
  const got = [];
  for await (const e of events("/stream/replay", new AbortController().signal)) got.push(e);
  expect(got).toEqual([{ event: "start", data: { simulation: true } }, { event: "end", data: {} }]);
});

test("the replay page says it is a simulation", async () => {
  server(base);
  show("/monitor");
  expect(await screen.findByText(/This is not a live network feed/)).toBeInTheDocument();
});
