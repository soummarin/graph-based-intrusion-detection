import cytoscape from "cytoscape";
import { useEffect, useRef } from "react";

export type GNode = { id: string; size: number; tone: "benign" | "threat" | "focus"; label?: boolean };
export type GEdge = { source: string; target: string; width: number; tone: "benign" | "threat" | "anomaly" };
const C = { benign: "#3b96c8", threat: "#e0674a", anomaly: "#8e7bea", focus: "#e6eef1" };

export function NetworkGraph({ nodes, edges, onNode, onEdge, height = 520, label }: { nodes: GNode[]; edges: GEdge[]; onNode?: (id: string) => void; onEdge?: (s: string, t: string) => void; height?: number; label: string }) {
  const box = useRef<HTMLDivElement>(null), cy = useRef<cytoscape.Core | null>(null), handlers = useRef({ onNode, onEdge });
  handlers.current = { onNode, onEdge };
  useEffect(() => {
    if (!box.current) return;
    const g = (cy.current = cytoscape({
      container: box.current,
      elements: [
        ...nodes.map((n) => ({ data: { id: n.id, size: n.size, color: C[n.tone], label: n.label || n.tone !== "benign" ? n.id : "" } })),
        ...edges.map((e, i) => ({ data: { id: `e${i}`, source: e.source, target: e.target, width: e.width, color: C[e.tone], z: e.tone === "benign" ? 0 : 1 } })),
      ],
      style: [
        { selector: "node", style: { width: "data(size)", height: "data(size)", "background-color": "data(color)", label: "data(label)", color: "#e6eef1", "font-size": 11, "font-family": "Schibsted Grotesk Variable", "text-outline-color": "#0f1c24", "text-outline-width": 2, "text-valign": "top", "text-margin-y": -3 } },
        { selector: "edge", style: { width: "data(width)", "line-color": "data(color)", "target-arrow-color": "data(color)", "target-arrow-shape": "triangle", "curve-style": "bezier", opacity: 0.75, "z-index": "data(z)" as unknown as number } },
        { selector: ":selected", style: { "border-width": 3, "border-color": "#7cc4e8", "line-color": "#7cc4e8", "target-arrow-color": "#7cc4e8", label: "data(id)" } },
        { selector: "edge:selected", style: { label: "" } },
      ],
      layout: { name: "cose", animate: false, randomize: false, nodeRepulsion: () => 9000, idealEdgeLength: () => 60, padding: 24 } as cytoscape.CoseLayoutOptions,
      minZoom: 0.15, maxZoom: 4, wheelSensitivity: 0.3,
    }));
    g.on("tap", "node", (e) => handlers.current.onNode?.(e.target.id()));
    g.on("tap", "edge", (e) => handlers.current.onEdge?.(e.target.data("source"), e.target.data("target")));
    return () => g.destroy();
  }, [nodes, edges]);
  return (
    <div className="relative">
      <div ref={box} role="img" aria-label={label} data-nodes={nodes.length} data-edges={edges.length} className="rounded-[5px] bg-bg" style={{ height }} />
      <button className="btn absolute top-3 right-3" onClick={() => cy.current?.fit(undefined, 24)}>Fit to view</button>
    </div>
  );
}
