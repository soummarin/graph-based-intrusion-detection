export const int = (n: number | null | undefined) => (n == null ? "n/a" : n.toLocaleString("en-US"));
export const pct = (n: number | null | undefined, d = 1) => (n == null ? "n/a" : `${(n * 100).toFixed(d)}%`);
export const dec = (n: number | null | undefined, d = 3) => (n == null ? "n/a" : n.toFixed(d));
export const clock = (t: string) => t.slice(11, 16);
export const day = (t: string) => t.slice(0, 16).replace("T", " ");
export const words = (s: string) => { const t = s.replace(/_/g, " "); return t[0].toUpperCase() + t.slice(1); };
export const proto = (p: number) => ({ 6: "TCP", 17: "UDP", 1: "ICMP" } as Record<number, string>)[p] ?? String(p);
export const bytes = (n: number) => (n > 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${(n / 1e3).toFixed(0)} KB`);
export const PROTOCOLS: Record<string, string> = {
  random: "Random minutes", temporal: "Later in time", unseen_dos_ddos: "Unseen DDoS", unseen_port_scan: "Unseen port scan", unseen_web_attack: "Unseen web attack",
  unseen_brute_force: "Unseen brute force", unseen_botnet: "Unseen botnet", unseen_infiltration: "Unseen infiltration",
};
export const COLORS = ["#3b96c8", "#e0674a", "#8e7bea", "#a8921c", "#c7609f"];
export const TRIAGE: Record<string, string> = {
  predicted_malicious_and_anomalous: "Malicious and anomalous", predicted_malicious: "Malicious", anomaly_unclassified: "Anomaly, unclassified", no_finding: "No finding",
};
