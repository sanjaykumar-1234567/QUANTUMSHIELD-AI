import { useEffect, useMemo, useState } from "react";
import { api } from "../services/api";
import type { GraphNode, GraphResponse } from "../types/api";

const CATEGORY_COLORS: Record<string, string> = {
  application: "#22d3ee",
  domain: "#60a5fa",
  certificate: "#34d399",
  ca: "#a78bfa",
  algorithm: "#f59e0b",
  dependency: "#94a3b8",
  vulnerability: "#f43f5e",
};

export function AssetGraphPage() {
  const [graphData, setGraphData] = useState<GraphResponse | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [scanPath, setScanPath] = useState("");
  const [pemText, setPemText] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const loadGraph = () => {
    api.getLatestGraph().then(setGraphData).catch(() => {});
  };

  useEffect(() => {
    loadGraph();
  }, []);

  const filteredNodes = useMemo(() => {
    const nodes = graphData?.graph.nodes ?? [];
    return nodes.filter((n) => {
      const catOk = categoryFilter === "all" || n.category === categoryFilter;
      const qOk = !search || n.label.toLowerCase().includes(search.toLowerCase()) || n.id.toLowerCase().includes(search.toLowerCase());
      return catOk && qOk;
    });
  }, [graphData, categoryFilter, search]);

  const handleScan = async () => {
    if (!scanPath.trim()) return;
    setStatusMsg(null);
    try {
      const res = await api.scanAssets(scanPath.trim());
      setStatusMsg(`Scanned ${res.files_scanned} files: ${res.findings_count} findings, ${res.secrets_redacted_count} secrets redacted.`);
      const g = await api.buildGraph();
      setGraphData(g);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Scan failed");
    }
  };

  const handleParseCert = async () => {
    if (!pemText.trim()) return;
    setStatusMsg(null);
    try {
      await api.parseCertificate(pemText);
      setStatusMsg("X.509 certificate parsed and added to trust graph.");
      const g = await api.buildGraph();
      setGraphData(g);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Certificate parse failed");
    }
  };

  // Deterministic circular layout for SVG rendering
  const nodePositions = useMemo(() => {
    const pos: Record<string, { x: number; y: number }> = {};
    const n = filteredNodes.length || 1;
    filteredNodes.forEach((node, idx) => {
      const angle = (2 * Math.PI * idx) / n;
      pos[node.id] = {
        x: 260 + 185 * Math.cos(angle),
        y: 170 + 130 * Math.sin(angle),
      };
    });
    return pos;
  }, [filteredNodes]);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Crypto Asset Graph</h2>
          <p className="text-sm text-slate-400 mt-1">
            NetworkX trust &amp; dependency graph with provenance-tracked edges and safe asset discovery.
          </p>
        </div>
        <button
          type="button"
          onClick={() => api.buildGraph().then(setGraphData)}
          className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white"
        >
          Rebuild Graph Snapshot
        </button>
      </header>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-xs font-semibold text-slate-200">Safe Directory Asset Scan (Read-Only)</h3>
          <div className="flex gap-2">
            <input
              type="text"
              placeholder="Explicit directory path (e.g. C:\projects new\QUANTUMSHIELD\data\samples)"
              value={scanPath}
              onChange={(e) => setScanPath(e.target.value)}
              className="flex-1 rounded bg-slate-950 border border-slate-700 px-3 py-1.5 text-xs text-slate-100"
            />
            <button
              type="button"
              onClick={handleScan}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
            >
              Scan
            </button>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-xs font-semibold text-slate-200">Parse Public X.509 PEM Certificate</h3>
          <div className="flex gap-2">
            <input
              type="text"
              placeholder="Paste -----BEGIN CERTIFICATE----- PEM (private keys rejected)"
              value={pemText}
              onChange={(e) => setPemText(e.target.value)}
              className="flex-1 rounded bg-slate-950 border border-slate-700 px-3 py-1.5 text-xs text-slate-100"
            />
            <button
              type="button"
              onClick={handleParseCert}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
            >
              Parse
            </button>
          </div>
        </div>
      </div>

      {statusMsg && <p className="text-xs text-cyan-300">{statusMsg}</p>}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex gap-2">
              <input
                type="text"
                placeholder="Search nodes..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="rounded bg-slate-950 border border-slate-700 px-2.5 py-1 text-xs text-slate-100"
              />
              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="rounded bg-slate-950 border border-slate-700 px-2.5 py-1 text-xs text-slate-200"
              >
                <option value="all">All Categories</option>
                <option value="application">Applications</option>
                <option value="certificate">Certificates</option>
                <option value="ca">Certificate Authorities</option>
                <option value="algorithm">Algorithms</option>
                <option value="dependency">Dependencies</option>
                <option value="vulnerability">Vulnerabilities</option>
              </select>
            </div>
            <span className="text-xs text-slate-400">
              {graphData?.metrics.node_count ?? 0} nodes / {graphData?.metrics.edge_count ?? 0} edges
            </span>
          </div>

          {filteredNodes.length === 0 ? (
            <div className="h-72 flex items-center justify-center text-xs text-slate-500">
              No graph nodes yet. Run an asset scan, parse a certificate, or run a sample integrity scan.
            </div>
          ) : (
            <svg viewBox="0 0 520 340" className="w-full h-80 bg-slate-950/70 rounded border border-slate-800">
              {(graphData?.graph.edges ?? []).map((e, idx) => {
                const s = nodePositions[e.source];
                const t = nodePositions[e.target];
                if (!s || !t) return null;
                return (
                  <line
                    key={idx}
                    x1={s.x}
                    y1={s.y}
                    x2={t.x}
                    y2={t.y}
                    stroke="#334155"
                    strokeWidth={1.2}
                  />
                );
              })}
              {filteredNodes.map((node) => {
                const p = nodePositions[node.id];
                if (!p) return null;
                const fill = CATEGORY_COLORS[node.category] ?? "#94a3b8";
                const isSelected = selectedNode?.id === node.id;
                return (
                  <g
                    key={node.id}
                    onClick={() => setSelectedNode(node)}
                    className="cursor-pointer"
                  >
                    <circle
                      cx={p.x}
                      cy={p.y}
                      r={isSelected ? 11 : 8}
                      fill={fill}
                      stroke={isSelected ? "#ffffff" : "#0f172a"}
                      strokeWidth={2}
                    />
                    <text
                      x={p.x}
                      y={p.y + 18}
                      textAnchor="middle"
                      fill="#cbd5e1"
                      fontSize="9"
                    >
                      {node.label.slice(0, 18)}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-white">Node Inspector</h3>
            {selectedNode ? (
              <div className="mt-2 text-xs space-y-1">
                <div className="text-cyan-300 font-medium break-all">{selectedNode.label}</div>
                <div className="text-slate-400">Category: {selectedNode.category}</div>
                <div className="text-slate-500 break-all">ID: {selectedNode.id}</div>
              </div>
            ) : (
              <p className="text-xs text-slate-500 mt-2">Click a node in the graph to inspect attributes.</p>
            )}
          </div>

          <div className="border-t border-slate-800 pt-3">
            <h3 className="text-sm font-semibold text-white">High-Impact Dependencies</h3>
            <ul className="mt-2 space-y-1.5 text-xs">
              {(graphData?.metrics.high_impact_nodes ?? []).slice(0, 5).map((h) => (
                <li key={h.node_id} className="flex justify-between text-slate-300">
                  <span className="truncate pr-2">{h.label}</span>
                  <span className="text-cyan-400 shrink-0">in={h.in_degree}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="border-t border-slate-800 pt-3">
            <h3 className="text-sm font-semibold text-white">Migration Bottlenecks (in &ge; 2)</h3>
            {(graphData?.metrics.migration_bottlenecks ?? []).length === 0 ? (
              <p className="text-xs text-slate-500 mt-1">None detected in current graph.</p>
            ) : (
              <ul className="mt-2 space-y-1.5 text-xs">
                {(graphData?.metrics.migration_bottlenecks ?? []).map((b) => (
                  <li key={b.node_id} className="flex justify-between text-amber-300">
                    <span className="truncate pr-2">{b.label} ({b.category})</span>
                    <span className="shrink-0">in={b.in_degree}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
