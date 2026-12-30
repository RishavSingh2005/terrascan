"use client";

import cytoscape, { Core } from "cytoscape";
import { useEffect, useRef, useState } from "react";
import { GraphData } from "@/lib/api";

export default function GraphPanel({ data, compact = false }: { data: GraphData; compact?: boolean }) {
  const container = useRef<HTMLDivElement>(null);
  const instance = useRef<Core | null>(null);
  const [selection, setSelection] = useState<string>();

  useEffect(() => {
    if (!container.current) return;
    const graph = cytoscape({
      container: container.current,
      elements: [
        ...data.nodes.map((node) => ({ data: { id: String(node.id), label: node.label, shortLabel: node.label.length > 12 ? `${node.label.slice(0, 10)}…` : node.label, type: node.type, criticality: node.criticality } })),
        ...data.edges.map((edge) => ({ data: { id: `r-${edge.id}`, source: String(edge.source), target: String(edge.target), label: edge.type, confidence: edge.confidence, evidence: edge.evidence_ref ?? "" } })),
      ],
      layout: { name: "cose", animate: false, fit: true, padding: compact ? 34 : 56, nodeRepulsion: () => compact ? 7000 : 3400, idealEdgeLength: () => compact ? 145 : 110, componentSpacing: compact ? 55 : 35, numIter: 250 },
      minZoom: 0.3,
      maxZoom: 2.5,
      style: [
        { selector: "node", style: { "background-color": "#1b3038", "border-color": "#63d0b7", "border-width": "1.25px", label: compact ? "data(shortLabel)" : "data(label)", color: "#edf3f5", "font-size": compact ? "8px" : "11px", "font-family": "Cascadia Code, monospace", "text-wrap": "ellipsis", "text-max-width": compact ? "76px" : "140px", "text-valign": "bottom", "text-margin-y": 8, width: compact ? "17px" : "22px", height: compact ? "17px" : "22px" } },
        { selector: 'node[type = "domain"], node[type = "hostname"]', style: { shape: "round-rectangle" } },
        { selector: 'node[type = "ip_address"]', style: { shape: "diamond" } },
        { selector: 'node[type = "certificate"]', style: { shape: "hexagon" } },
        { selector: "edge", style: { width: "1px", "line-color": "#526571", "target-arrow-color": "#526571", "target-arrow-shape": "triangle", "curve-style": "bezier", label: compact ? "" : "data(label)", color: "#99aab7", "font-size": "9px", "text-rotation": "autorotate", "text-background-color": "#171e26", "text-background-opacity": 0.9, "text-background-padding": "2px" } },
        { selector: "edge:selected", style: { "line-color": "#62c5b5", "target-arrow-color": "#62c5b5", width: "2.5px" } },
        { selector: "node:selected", style: { "border-color": "#e5ebf0", "border-width": "2.5px", "background-color": "#39766f" } },
      ],
    });
    instance.current = graph;
    graph.on("tap", "node", (event) => setSelection(event.target.data("label")));
    graph.on("tap", "edge", (event) => {
      const edge = event.target;
      const confidence = Number(edge.data("confidence"));
      setSelection(`${edge.data("label")} · ${Math.round(confidence * 100)}% confidence${edge.data("evidence") ? ` · evidence ${edge.data("evidence")}` : ""}`);
    });
    return () => { graph.destroy(); instance.current = null; };
  }, [data, compact]);

  return <div className={`cytoscape-wrap ${compact ? "cytoscape-compact" : ""}`}><div ref={container} className="cytoscape-canvas" role="img" aria-label="Interactive asset relationship graph" />{!compact && <div className="graph-controls"><button onClick={() => instance.current?.zoom(instance.current.zoom() * 1.2)} aria-label="Zoom in">+</button><button onClick={() => instance.current?.zoom(instance.current.zoom() / 1.2)} aria-label="Zoom out">−</button><button onClick={() => instance.current?.fit(undefined, 36)} aria-label="Fit graph">Fit</button></div>}{selection && <div className="graph-selection" role="status">{selection}<button aria-label="Dismiss graph selection" onClick={() => setSelection(undefined)}>×</button></div>}</div>;
}
