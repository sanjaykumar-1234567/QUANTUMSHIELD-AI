import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../services/api";

export function CbomPage() {
  const [snapshots, setSnapshots] = useState<Array<Record<string, unknown>>>([]);
  const [activeDetail, setActiveDetail] = useState<Record<string, unknown> | null>(null);
  const [versionTag, setVersionTag] = useState("1.0.0");
  const [search, setSearch] = useState("");
  const [filterClass, setFilterClass] = useState("all");
  const [importJson, setImportJson] = useState("");
  const [diffResult, setDiffResult] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadSnapshots = useCallback(async () => {
    setError(null);
    try {
      const res = await api.getCbomSnapshots();
      setSnapshots(res.snapshots);
      if (res.snapshots.length > 0 && !activeDetail) {
        const det = await api.getCbomSnapshotDetail(String(res.snapshots[0].snapshot_id));
        setActiveDetail(det);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load CBOM snapshots");
    }
  }, [activeDetail]);

  useEffect(() => {
    void loadSnapshots();
  }, [loadSnapshots]);

  const handleGenerate = async () => {
    setError(null);
    try {
      const res = await api.generateCbomSnapshot({ version_tag: versionTag, source: "enterprise_inventory" });
      setActiveDetail(res);
      await loadSnapshots();
    } catch (err) {
      setError(err instanceof Error ? err.message : "CBOM generation failed");
    }
  };

  const handleImport = async () => {
    setError(null);
    try {
      const parsed = JSON.parse(importJson) as Record<string, unknown>;
      const res = await api.importCbom("imported-1.0", parsed);
      const det = await api.getCbomSnapshotDetail(String(res.snapshot_id));
      setActiveDetail(det);
      setImportJson("");
      await loadSnapshots();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid CBOM JSON or schema validation failed");
    }
  };

  const handleDiff = async () => {
    if (snapshots.length < 2) return;
    setError(null);
    try {
      const res = await api.diffCbomSnapshots(String(snapshots[1].snapshot_id), String(snapshots[0].snapshot_id));
      setDiffResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "CBOM diff failed");
    }
  };

  const summary = (activeDetail?.summary as Record<string, unknown>) || {};
  const bom = (activeDetail?.bom as { components?: Array<Record<string, unknown>> }) || {};
  const components = bom.components || [];

  const algoChartData = useMemo(() => {
    const dist = (summary.algorithm_distribution as Record<string, number>) || {};
    return Object.entries(dist)
      .map(([name, count]) => ({ name, count }))
      .slice(0, 10);
  }, [summary]);

  const filteredComponents = useMemo(() => {
    return components.filter((c) => {
      const cp = (c.cryptoProperties as Record<string, unknown>) || {};
      const qcls = String(cp.quantumClassification || "other");
      const matchesClass = filterClass === "all" || qcls === filterClass;
      const q = search.trim().toLowerCase();
      const matchesSearch = !q || String(c.name || "").toLowerCase().includes(q) || qcls.toLowerCase().includes(q);
      return matchesClass && matchesSearch;
    });
  }, [components, filterClass, search]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Cryptographic Bill of Materials (CBOM)</h2>
          <p className="text-xs text-slate-400">
            CycloneDX 1.6-compatible CBOM generation, schema validation, SHA-256 snapshotting, and inventory diffing.
          </p>
        </div>
        <div className="flex gap-2 text-xs">
          <input value={versionTag} onChange={(e) => setVersionTag(e.target.value)} className="w-24 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200" />
          <button type="button" onClick={() => void handleGenerate()} className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-medium">
            Generate CBOM Snapshot
          </button>
          {activeDetail && (
            <a href={api.getCbomExportUrl(String(activeDetail.snapshot_id))} className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-medium">
              Export JSON
            </a>
          )}
        </div>
      </div>

      {error && <div className="rounded border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-200">{error}</div>}

      {/* Quantum vs CVE Distinction Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-slate-400">Quantum-Vulnerable Components</div>
          <div className="text-lg font-bold text-amber-300">
            {String(((summary.quantum_classification as Record<string, number>) || {})["classical-quantum-vulnerable"] ?? 0)}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-slate-400">Components with Known CVEs</div>
          <div className="text-lg font-bold text-cyan-300">{String(summary.vulnerable_components ?? 0)}</div>
        </div>
        <div className="rounded-lg border border-amber-700/40 bg-amber-950/20 p-3 text-[11px] text-amber-200/90 flex items-center">
          Zero known CVEs does NOT imply quantum safety; classical RSA/ECC remains vulnerable to future CRQCs.
        </div>
      </div>

      {/* Analytics */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-cyan-300">Algorithm Distribution (Snapshot Components: {components.length})</h3>
          {algoChartData.length > 0 ? (
            <div className="h-48">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={algoChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Bar dataKey="count" fill="#22d3ee" name="Components" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Generate a CBOM snapshot to inspect algorithm and library distribution.</p>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">Snapshot History ({snapshots.length}) &amp; Import</h3>
            <button type="button" onClick={() => void handleDiff()} disabled={snapshots.length < 2} className="px-2.5 py-1 rounded bg-slate-800 disabled:opacity-40 text-xs text-slate-200">
              Diff Latest Two
            </button>
          </div>
          {diffResult && (
            <div className="rounded bg-slate-950/70 border border-slate-800 p-2 text-[11px] text-slate-300">
              Added: <strong>{String(diffResult.added_count)}</strong> | Removed: <strong>{String(diffResult.removed_count)}</strong> | Changed: <strong>{String(diffResult.changed_count)}</strong>
            </div>
          )}
          <textarea
            rows={3}
            value={importJson}
            onChange={(e) => setImportJson(e.target.value)}
            placeholder='Paste CycloneDX CBOM JSON ({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[...]})'
            className="w-full rounded bg-slate-950 border border-slate-700 p-2 text-xs font-mono text-slate-200"
          />
          <button type="button" onClick={() => void handleImport()} disabled={!importJson.trim()} className="px-3 py-1 rounded bg-indigo-600 disabled:opacity-40 text-xs text-white font-medium">
            Validate &amp; Import CBOM
          </button>
        </section>
      </div>

      {/* Component Table */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-cyan-300">CBOM Components ({filteredComponents.length})</h3>
          <div className="flex gap-2 text-xs">
            <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search components..." className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200" />
            <select value={filterClass} onChange={(e) => setFilterClass(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200">
              <option value="all">All Classifications</option>
              <option value="classical-quantum-vulnerable">Classical Vulnerable</option>
              <option value="post-quantum">Post-Quantum</option>
              <option value="hybrid">Hybrid</option>
              <option value="dependency">Software Dependency</option>
            </select>
          </div>
        </div>
        <div className="max-h-72 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-1.5">Component</th>
                <th>Type</th>
                <th>Primitive</th>
                <th>Classification</th>
                <th>Migration</th>
              </tr>
            </thead>
            <tbody>
              {filteredComponents.slice(0, 50).map((c, idx) => {
                const cp = (c.cryptoProperties as Record<string, unknown>) || {};
                const ap = (cp.algorithmProperties as Record<string, unknown>) || {};
                return (
                  <tr key={String(c["bom-ref"] || idx)} className="border-b border-slate-800/60 text-slate-300">
                    <td className="py-1.5">{String(c.name)}</td>
                    <td>{String(c.type)}</td>
                    <td>{String(ap.primitive || "-")}</td>
                    <td>{String(cp.quantumClassification || "-")}</td>
                    <td>{String(cp.migrationStatus || "-")}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
