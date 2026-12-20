import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../services/api";

const EXPOSURE_COLORS: Record<string, string> = {
  quantum_vulnerable_public_key: "#f43f5e",
  classical_deprecated: "#ef4444",
  pqc_capable: "#10b981",
  symmetric_grover_margin: "#38bdf8",
  hashing: "#06b6d4",
  protocol_configuration: "#f59e0b",
  software_dependency: "#8b5cf6",
  unknown_unclassified: "#94a3b8",
};

export function EnterpriseAgilityPage() {
  const [assets, setAssets] = useState<Array<Record<string, unknown>>>([]);
  const [history, setHistory] = useState<Array<Record<string, unknown>>>([]);
  const [graphData, setGraphData] = useState<Record<string, unknown> | null>(null);
  const [exposure, setExposure] = useState<Record<string, unknown> | null>(null);
  const [policies, setPolicies] = useState<Array<Record<string, unknown>>>([]);
  const [policyEval, setPolicyEval] = useState<Record<string, unknown> | null>(null);
  const [readiness, setReadiness] = useState<Record<string, unknown> | null>(null);
  const [migPlan, setMigPlan] = useState<Record<string, unknown> | null>(null);
  const [entRec, setEntRec] = useState<Record<string, unknown> | null>(null);

  const [scanPath, setScanPath] = useState("./data");
  const [pemBundle, setPemBundle] = useState("");
  const [familyFilter, setFamilyFilter] = useState("");
  const [graphCategoryFilter, setGraphCategoryFilter] = useState("");
  const [graphExposureFilter, setGraphExposureFilter] = useState("");
  const [selectedNode, setSelectedNode] = useState<Record<string, unknown> | null>(null);

  const [sensitivity, setSensitivity] = useState("high");
  const [lifetimeYears, setLifetimeYears] = useState(10);
  const [selectedPolicyId, setSelectedPolicyId] = useState("");
  const [newPolicyName, setNewPolicyName] = useState("");
  const [newPolicyEnv, setNewPolicyEnv] = useState("staging");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [assetRes, histRes, polRes, graphRes, readyRes] = await Promise.all([
        api.getEnterpriseAssets(familyFilter || undefined),
        api.getEnterpriseHistory(),
        api.getPolicies(),
        api.buildPkigraph(),
        api.runEnterpriseReadiness(),
      ]);
      setAssets(assetRes.assets);
      setHistory(histRes.history);
      setPolicies(polRes.policies);
      if (!selectedPolicyId && polRes.policies.length > 0) {
        setSelectedPolicyId(String(polRes.policies[0].policy_id));
      }
      setGraphData(graphRes);
      setReadiness(readyRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load Enterprise Crypto-Agility data");
    } finally {
      setLoading(false);
    }
  }, [familyFilter, selectedPolicyId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleScan = async () => {
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.scanEnterpriseTarget(scanPath);
      setStatusMsg(`Scanned ${String(res.files_scanned)} files (${String(res.findings_count)} findings).`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan failed");
    }
  };

  const handleImportCerts = async () => {
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.importCertBundle(pemBundle, "ui_pem_import");
      setStatusMsg(`Imported ${String(res.imported_count)} X.509 certificate(s).`);
      setPemBundle("");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Certificate import failed");
    }
  };

  const handleRunExposure = async () => {
    setError(null);
    try {
      const res = await api.assessQuantumExposure({
        data_sensitivity: sensitivity,
        expected_data_lifetime_years: lifetimeYears,
        asset_criticality: "high",
      });
      setExposure(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Exposure assessment failed");
    }
  };

  const handleEvaluatePolicy = async () => {
    setError(null);
    try {
      const res = await api.evaluatePolicy(selectedPolicyId || undefined);
      setPolicyEval(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Policy evaluation failed");
    }
  };

  const handleCreatePolicy = async () => {
    if (!newPolicyName.trim()) return;
    setError(null);
    try {
      const created = await api.createPolicy({
        name: newPolicyName.trim(),
        environment: newPolicyEnv,
        rules: { require_pqc_readiness: true, min_rsa_bits: 3072, require_aes_256: true },
      });
      setNewPolicyName("");
      setSelectedPolicyId(String(created.policy_id));
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create policy");
    }
  };

  const handlePriorityAndDecision = async () => {
    setError(null);
    try {
      const [sim, rec] = await Promise.all([
        api.runMigrationWhatIf({ strategy: "phased", max_effort_days: 60 }),
        api.recommendForEnterprise({ min_nist_level: 3, preference: "pqc" }),
      ]);
      setMigPlan(sim);
      setEntRec(rec);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Priority & recommendation run failed");
    }
  };

  const algoDist = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const a of assets) {
      const fam = String(a.algorithm_family || "Unknown");
      counts[fam] = (counts[fam] || 0) + 1;
    }
    return Object.entries(counts).map(([family, count]) => ({ family, count }));
  }, [assets]);

  const graphNodes = useMemo(() => {
    const raw = ((graphData?.graph as { nodes?: Array<Record<string, unknown>> })?.nodes || []);
    return raw.filter((n) => {
      if (graphCategoryFilter && n.category !== graphCategoryFilter) return false;
      if (graphExposureFilter && n.quantum_exposure !== graphExposureFilter) return false;
      return true;
    });
  }, [graphData, graphCategoryFilter, graphExposureFilter]);

  const readinessBars = useMemo(() => {
    const dims = (readiness?.dimensions as Record<string, number | null>) || {};
    return [
      { name: "Completeness", value: dims.inventory_completeness ?? 0 },
      { name: "PQC Ready", value: dims.pqc_readiness ?? 0 },
      { name: "Agility", value: dims.algorithm_agility ?? 0 },
      { name: "Cert Health", value: dims.certificate_health ?? 0 },
      { name: "Dep Complex.", value: dims.dependency_complexity ?? 0 },
      { name: "Mig. Prep", value: dims.migration_preparedness ?? 0 },
      { name: "Policy", value: dims.policy_compliance ?? 0 },
    ];
  }, [readiness]);

  const exposureBreakdown = useMemo(() => {
    const bd = (exposure?.category_breakdown as Record<string, number>) || {};
    return Object.entries(bd).map(([category, count]) => ({ category, count }));
  }, [exposure]);

  const historyTrend = useMemo(
    () =>
      [...history]
        .reverse()
        .map((h, i) => ({
          idx: `#${i + 1}`,
          assets: Number(h.asset_count || 0),
          newAssets: Number(h.new_assets_count || 0),
        })),
    [history],
  );

  const metrics = (graphData?.metrics as Record<string, unknown>) || {};

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-100">Enterprise Crypto-Agility & PKIGRAPH</h2>
          <p className="text-sm text-slate-400">
            Read-only cryptographic inventory, NetworkX trust & dependency centrality, quantum exposure scoring, policies, and continuous monitoring.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          disabled={loading}
          className="px-3 py-1.5 rounded bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 text-xs font-medium hover:bg-cyan-500/30"
        >
          {loading ? "Refreshing..." : "Refresh All"}
        </button>
      </div>

      {error && (
        <div className="rounded border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>
      )}
      {statusMsg && (
        <div className="rounded border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">{statusMsg}</div>
      )}

      {/* 6. Enterprise Readiness Dashboard */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-cyan-300">6. Enterprise Readiness & Coverage</h3>
            <p className="text-xs text-slate-400">
              {String(readiness?.limitations || "Calculated strictly from observed SQLite inventory.")}
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs">
            <span className="px-2.5 py-1 rounded bg-slate-800 text-slate-200">
              Score:{" "}
              <strong className="text-cyan-300">
                {readiness?.readiness_score !== null && readiness?.readiness_score !== undefined
                  ? `${String(readiness.readiness_score)} / 100`
                  : "Insufficient Data"}
              </strong>
            </span>
            <span className="px-2.5 py-1 rounded bg-slate-800 text-slate-300">
              Confidence: <strong>{String(readiness?.confidence_level || "n/a")}</strong>
            </span>
            <span className="px-2.5 py-1 rounded bg-slate-800 text-slate-300">
              Inventory Count: <strong>{String(readiness?.inventory_coverage ?? 0)}</strong>
            </span>
          </div>
        </div>
        <div className="h-52">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={readinessBars}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
              <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={11} />
              <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
              <Bar dataKey="value" fill="#22d3ee" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      {/* 1. Enterprise Asset Inventory */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-cyan-300">1. Enterprise Asset Inventory</h3>
          <div className="flex items-center gap-2">
            <select
              value={familyFilter}
              onChange={(e) => setFamilyFilter(e.target.value)}
              className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-xs text-slate-200"
            >
              <option value="">All Algorithm Families</option>
              <option value="RSA">RSA</option>
              <option value="ECC">ECC</option>
              <option value="X25519">X25519</option>
              <option value="AES">AES</option>
              <option value="ML-KEM">ML-KEM</option>
              <option value="ML-DSA">ML-DSA</option>
              <option value="Weak-Legacy">Weak-Legacy</option>
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-2 rounded border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs font-medium text-slate-300">Read-Only Directory Scan (Private keys excluded)</p>
            <div className="flex gap-2">
              <input
                value={scanPath}
                onChange={(e) => setScanPath(e.target.value)}
                placeholder="./data"
                className="flex-1 rounded bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200"
              />
              <button
                type="button"
                onClick={() => void handleScan()}
                className="px-3 py-1.5 rounded bg-cyan-600 text-xs font-medium text-white hover:bg-cyan-500"
              >
                Scan Target
              </button>
            </div>
          </div>

          <div className="space-y-2 rounded border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs font-medium text-slate-300">Import Public X.509 PEM Bundle (Private keys rejected)</p>
            <div className="flex gap-2">
              <textarea
                rows={2}
                value={pemBundle}
                onChange={(e) => setPemBundle(e.target.value)}
                placeholder="-----BEGIN CERTIFICATE----- ..."
                className="flex-1 rounded bg-slate-900 border border-slate-700 px-2.5 py-1 text-xs text-slate-200 font-mono"
              />
              <button
                type="button"
                onClick={() => void handleImportCerts()}
                disabled={!pemBundle.trim()}
                className="px-3 py-1.5 rounded bg-emerald-600 disabled:opacity-40 text-xs font-medium text-white hover:bg-emerald-500"
              >
                Import PEM
              </button>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="h-48 lg:col-span-1">
            {algoDist.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 border border-dashed border-slate-800 rounded">
                No discovered assets yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={algoDist}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="family" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Bar dataKey="count" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>

          <div className="lg:col-span-2 max-h-48 overflow-auto rounded border border-slate-800">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950 text-slate-400 sticky top-0">
                <tr>
                  <th className="p-2">Asset</th>
                  <th className="p-2">Category</th>
                  <th className="p-2">Algorithm</th>
                  <th className="p-2">Family</th>
                  <th className="p-2">Provenance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {assets.slice(0, 40).map((a) => (
                  <tr key={String(a.asset_id)} className="hover:bg-slate-800/40">
                    <td className="p-2 text-slate-200 font-mono truncate max-w-[180px]">{String(a.asset_name)}</td>
                    <td className="p-2 text-slate-400">{String(a.asset_category)}</td>
                    <td className="p-2 text-cyan-300">{String(a.algorithm)}</td>
                    <td className="p-2 text-slate-300">{String(a.algorithm_family)}</td>
                    <td className="p-2 text-slate-400 truncate max-w-[140px]">{String(a.evidence_provenance)}</td>
                  </tr>
                ))}
                {assets.length === 0 && (
                  <tr>
                    <td colSpan={5} className="p-4 text-center text-slate-500">
                      No enterprise assets recorded. Run a directory scan or import certificates above.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* 2. PKIGRAPH Explorer */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-cyan-300">2. Advanced PKIGRAPH Explorer</h3>
            <p className="text-xs text-slate-400">
              Nodes: {String(metrics.node_count ?? 0)} | Edges: {String(metrics.edge_count ?? 0)} | Max Depth:{" "}
              {String(metrics.max_dependency_depth ?? 0)} | Bottlenecks:{" "}
              {String(((metrics.migration_bottlenecks as unknown[]) || []).length)}
            </p>
          </div>
          <div className="flex gap-2">
            <select
              value={graphCategoryFilter}
              onChange={(e) => setGraphCategoryFilter(e.target.value)}
              className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-xs text-slate-200"
            >
              <option value="">All Categories</option>
              <option value="application">application</option>
              <option value="certificate">certificate</option>
              <option value="algorithm">algorithm</option>
              <option value="ca">ca</option>
              <option value="dependency">dependency</option>
            </select>
            <select
              value={graphExposureFilter}
              onChange={(e) => setGraphExposureFilter(e.target.value)}
              className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-xs text-slate-200"
            >
              <option value="">All Exposure Classes</option>
              <option value="quantum_vulnerable">quantum_vulnerable</option>
              <option value="classical_deprecated">classical_deprecated</option>
              <option value="pqc_capable">pqc_capable</option>
              <option value="expired_or_expiring">expired_or_expiring</option>
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2 max-h-56 overflow-auto rounded border border-slate-800">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950 text-slate-400 sticky top-0">
                <tr>
                  <th className="p-2">Node</th>
                  <th className="p-2">Category</th>
                  <th className="p-2">In-Deg</th>
                  <th className="p-2">Betweenness</th>
                  <th className="p-2">Depth</th>
                  <th className="p-2">Exposure</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {graphNodes.slice(0, 40).map((n) => (
                  <tr
                    key={String(n.id)}
                    onClick={() => setSelectedNode(n)}
                    className="cursor-pointer hover:bg-cyan-500/10"
                  >
                    <td className="p-2 text-slate-200 font-mono truncate max-w-[160px]">{String(n.label)}</td>
                    <td className="p-2 text-slate-400">{String(n.category)}</td>
                    <td className="p-2 text-cyan-300">{String(n.in_degree ?? 0)}</td>
                    <td className="p-2 text-slate-300">{String(n.betweenness_centrality ?? 0)}</td>
                    <td className="p-2 text-slate-300">{String(n.dependency_depth ?? 0)}</td>
                    <td className="p-2 text-amber-300">{String(n.quantum_exposure || "n/a")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="rounded border border-slate-800 bg-slate-950/60 p-3 text-xs space-y-2">
            <p className="font-semibold text-slate-200">Node Inspector</p>
            {selectedNode ? (
              <div className="space-y-1 text-slate-300">
                <p><strong>ID:</strong> <span className="font-mono text-cyan-300">{String(selectedNode.id)}</span></p>
                <p><strong>Category:</strong> {String(selectedNode.category)}</p>
                <p><strong>Degree Centrality:</strong> {String(selectedNode.degree_centrality ?? 0)}</p>
                <p><strong>Betweenness:</strong> {String(selectedNode.betweenness_centrality ?? 0)}</p>
                <p><strong>Dependency Depth:</strong> {String(selectedNode.dependency_depth ?? 0)}</p>
                <p><strong>Action:</strong> <span className="text-emerald-300">{String(selectedNode.recommended_action)}</span></p>
              </div>
            ) : (
              <p className="text-slate-500">Click any node in the PKIGRAPH table to inspect centrality and recommended action.</p>
            )}
          </div>
        </div>
      </section>

      {/* 3. Quantum Exposure & 5. Policy Manager */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">3. Quantum Exposure Assessment</h3>
            <button
              type="button"
              onClick={() => void handleRunExposure()}
              className="px-3 py-1 rounded bg-cyan-600 text-xs font-medium text-white hover:bg-cyan-500"
            >
              Assess Exposure
            </button>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <select
              value={sensitivity}
              onChange={(e) => setSensitivity(e.target.value)}
              className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200"
            >
              <option value="low">Sensitivity: Low</option>
              <option value="medium">Sensitivity: Medium</option>
              <option value="high">Sensitivity: High</option>
              <option value="critical">Sensitivity: Critical</option>
            </select>
            <input
              type="number"
              min={1}
              max={50}
              value={lifetimeYears}
              onChange={(e) => setLifetimeYears(Number(e.target.value))}
              className="w-28 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200"
              title="Expected data lifetime (years)"
            />
          </div>
          {exposure ? (
            <div className="space-y-3 text-xs">
              <p className="text-slate-300">
                Avg Exposure: <strong className="text-rose-300">{String(exposure.avg_exposure_score ?? "n/a")}</strong> | Coverage:{" "}
                <strong>{String(exposure.evidence_coverage)}%</strong> | Confidence: <strong>{String(exposure.confidence_level)}</strong>
              </p>
              <p className="text-[11px] font-mono text-slate-400 bg-slate-950 p-2 rounded">{String(exposure.formula)}</p>
              <div className="h-40">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={exposureBreakdown}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="category" stroke="#94a3b8" fontSize={9} />
                    <YAxis stroke="#94a3b8" fontSize={10} />
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                    <Bar dataKey="count">
                      {exposureBreakdown.map((entry) => (
                        <Cell key={entry.category} fill={EXPOSURE_COLORS[entry.category] || "#38bdf8"} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Run exposure assessment to separate public-key, symmetric, hash, and PQC classifications.</p>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">5. Crypto-Agility Policy Manager</h3>
            <button
              type="button"
              onClick={() => void handleEvaluatePolicy()}
              className="px-3 py-1 rounded bg-amber-600 text-xs font-medium text-white hover:bg-amber-500"
            >
              Evaluate Policy
            </button>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <select
              value={selectedPolicyId}
              onChange={(e) => setSelectedPolicyId(e.target.value)}
              className="flex-1 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200"
            >
              {policies.map((p) => (
                <option key={String(p.policy_id)} value={String(p.policy_id)}>
                  {String(p.name)} ({String(p.environment)})
                </option>
              ))}
            </select>
          </div>
          <div className="flex gap-2 text-xs">
            <input
              value={newPolicyName}
              onChange={(e) => setNewPolicyName(e.target.value)}
              placeholder="New strict policy name"
              className="flex-1 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200"
            />
            <select
              value={newPolicyEnv}
              onChange={(e) => setNewPolicyEnv(e.target.value)}
              className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200"
            >
              <option value="production">production</option>
              <option value="staging">staging</option>
            </select>
            <button
              type="button"
              onClick={() => void handleCreatePolicy()}
              className="px-2.5 py-1 rounded bg-slate-700 text-slate-100 hover:bg-slate-600"
            >
              Add Profile
            </button>
          </div>
          {policyEval ? (
            <div className="space-y-2 text-xs">
              <p className="text-slate-300">
                Compliance Ratio: <strong className="text-cyan-300">{String(policyEval.compliance_ratio ?? "n/a")}%</strong> | Violations:{" "}
                <strong className="text-rose-300">{String(policyEval.violation_count)}</strong>
              </p>
              <div className="max-h-36 overflow-auto rounded border border-slate-800 divide-y divide-slate-800">
                {((policyEval.violations as Array<Record<string, unknown>>) || []).slice(0, 20).map((v, i) => (
                  <div key={i} className="p-2 text-[11px]">
                    <span className="font-semibold text-amber-300">[{String(v.severity)}]</span> {String(v.asset_name)} — {String(v.message)}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Evaluate a policy profile against your discovered inventory.</p>
          )}
        </section>
      </div>

      {/* 4. Migration Priority Center & Decision Intelligence Link + 7. Continuous Monitoring */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">4. Migration Priority & Decision Intelligence</h3>
            <button
              type="button"
              onClick={() => void handlePriorityAndDecision()}
              className="px-3 py-1 rounded bg-emerald-600 text-xs font-medium text-white hover:bg-emerald-500"
            >
              Run Enterprise Plan
            </button>
          </div>
          {migPlan && entRec ? (
            <div className="space-y-2 text-xs text-slate-300">
              <p>
                Assets Evaluated: <strong>{String(migPlan.asset_count)}</strong> | Total Effort:{" "}
                <strong>{String(migPlan.estimated_effort_days)}d</strong> | Residual Risk: <strong>{String(migPlan.residual_risk_score)}</strong>
              </p>
              {Boolean(entRec.kem_recommendation) && (
                <p className="text-emerald-300">
                  KEM Target: {String(((entRec.kem_recommendation as Record<string, unknown>).recommended as Record<string, unknown>)?.algorithm)}
                </p>
              )}
              {Boolean(entRec.signature_recommendation) && (
                <p className="text-cyan-300">
                  Signature Target: {String(((entRec.signature_recommendation as Record<string, unknown>).recommended as Record<string, unknown>)?.algorithm)}
                </p>
              )}
              <p className="text-[11px] text-slate-400">{String(entRec.evidence_note)}</p>
            </div>
          ) : (
            <p className="text-xs text-slate-500">
              Connect PKIGRAPH, inventory, and policy gaps directly into Decision Intelligence & Migration Waves.
            </p>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">7. Continuous Inventory Change Monitoring</h3>
          {historyTrend.length > 0 ? (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={historyTrend}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="idx" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Line type="monotone" dataKey="assets" stroke="#22d3ee" strokeWidth={2} name="Total Assets" />
                  <Line type="monotone" dataKey="newAssets" stroke="#10b981" strokeWidth={2} name="New Assets" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="text-xs text-slate-500">No historical scan snapshots recorded yet. Run a scan or import certificates to start tracking diffs.</p>
          )}
        </section>
      </div>
    </div>
  );
}
