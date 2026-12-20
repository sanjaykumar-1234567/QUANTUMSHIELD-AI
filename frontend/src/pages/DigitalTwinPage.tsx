import { useCallback, useEffect, useState } from "react";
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

export function DigitalTwinPage() {
  const [twinState, setTwinState] = useState<Record<string, unknown> | null>(null);
  const [scenarios, setScenarios] = useState<Array<Record<string, unknown>>>([]);
  const [activeScenario, setActiveScenario] = useState<Record<string, unknown> | null>(null);
  const [comparison, setComparison] = useState<Array<Record<string, unknown>>>([]);

  const [name, setName] = useState("Hybrid ML-KEM-768 + ML-DSA-65 Transition");
  const [strategy, setStrategy] = useState("hybrid");
  const [kexAlgorithm, setKexAlgorithm] = useState("ML-KEM-768");
  const [sigAlgorithm, setSigAlgorithm] = useState("ML-DSA-65");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [st, sc] = await Promise.all([api.getDigitalTwinState(), api.getDigitalTwinScenarios()]);
      setTwinState(st);
      setScenarios(sc.scenarios);
      if (!activeScenario && sc.scenarios.length > 0) {
        setActiveScenario(sc.scenarios[0]);
      }
      if (sc.scenarios.length >= 2) {
        const cmp = await api.compareDigitalTwinScenarios(sc.scenarios.slice(0, 4).map((x) => String(x.scenario_id)));
        setComparison((cmp.comparison as Array<Record<string, unknown>>) || []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load Digital Twin state");
    }
  }, [activeScenario]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleRunScenario = async () => {
    setLoading(true);
    setError(null);
    try {
      const created = await api.createDigitalTwinScenario({
        name,
        strategy,
        kex_algorithm: kexAlgorithm,
        sig_algorithm: sigAlgorithm,
      });
      setActiveScenario(created);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scenario creation failed");
    } finally {
      setLoading(false);
    }
  };

  const classCounts = (twinState?.classification_counts as Record<string, number>) || {};
  const graph = (twinState?.graph as { nodes?: Array<Record<string, unknown>>; edges?: Array<Record<string, unknown>> }) || {};
  const impact = (activeScenario?.impact as Record<string, unknown>) || null;
  const waves = (impact?.migration_waves as Array<Record<string, unknown>>) || [];
  const assetPlan = (impact?.asset_plan as Array<Record<string, unknown>>) || [];

  const beforeAfterData = impact
    ? [
        { metric: "Classical-Only Exposure %", before: Number(impact.classical_exposure_before_pct || 0), after: Number(impact.classical_exposure_after_pct || 0) },
        { metric: "Pure PQC Coverage %", before: 0, after: Number(impact.pqc_coverage_pct || 0) },
        { metric: "Hybrid Coverage %", before: 0, after: Number(impact.hybrid_coverage_pct || 0) },
      ]
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Quantum Migration Digital Twin</h2>
          <p className="text-xs text-slate-400">
            Interactive enterprise migration simulation backed by live asset inventory, certificates, dependencies, and measured PQC benchmarks.
          </p>
        </div>
        <button type="button" onClick={() => void loadAll()} className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200">
          Refresh Twin
        </button>
      </div>

      {error && <div className="rounded border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-200">{error}</div>}

      {/* Top KPIs */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-[11px] text-slate-400">Enterprise Assets</div>
          <div className="text-lg font-bold text-cyan-300">{String(twinState?.asset_count ?? 0)}</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-[11px] text-slate-400">Certificates</div>
          <div className="text-lg font-bold text-amber-300">{String(twinState?.certificate_count ?? 0)}</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-[11px] text-slate-400">Dependencies</div>
          <div className="text-lg font-bold text-emerald-300">{String(twinState?.dependency_count ?? 0)}</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-[11px] text-slate-400">Classical Vulnerable</div>
          <div className="text-lg font-bold text-rose-400">{String(classCounts.classical_vulnerable ?? 0)}</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-[11px] text-slate-400">Twin Graph Nodes / Edges</div>
          <div className="text-lg font-bold text-slate-200">{String(twinState?.node_count ?? 0)} / {String(twinState?.edge_count ?? 0)}</div>
        </div>
      </div>

      {/* Scenario Builder */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <h3 className="text-sm font-semibold text-cyan-300">Simulate Migration Scenario</h3>
        <div className="grid grid-cols-1 md:grid-cols-5 gap-2 text-xs">
          <input value={name} onChange={(e) => setName(e.target.value)} className="md:col-span-2 rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-200" placeholder="Scenario name" />
          <select value={strategy} onChange={(e) => setStrategy(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-200">
            <option value="hybrid">Hybrid Classical + PQC</option>
            <option value="full_pqc">Full PQC Migration</option>
            <option value="risk_based">Prioritized Risk-Based</option>
            <option value="classical_only">Classical-Only Baseline</option>
            <option value="custom">Custom Strategy</option>
          </select>
          <select value={kexAlgorithm} onChange={(e) => setKexAlgorithm(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-200">
            <option value="ML-KEM-512">ML-KEM-512</option>
            <option value="ML-KEM-768">ML-KEM-768</option>
            <option value="ML-KEM-1024">ML-KEM-1024</option>
          </select>
          <div className="flex gap-2">
            <select value={sigAlgorithm} onChange={(e) => setSigAlgorithm(e.target.value)} className="flex-1 rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-200">
              <option value="ML-DSA-44">ML-DSA-44</option>
              <option value="ML-DSA-65">ML-DSA-65</option>
              <option value="ML-DSA-87">ML-DSA-87</option>
              <option value="SLH-DSA-SHA2-128s">SLH-DSA-SHA2-128s</option>
            </select>
            <button type="button" onClick={() => void handleRunScenario()} disabled={loading} className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-medium disabled:opacity-50">
              {loading ? "Running..." : "Simulate"}
            </button>
          </div>
        </div>
      </section>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-cyan-300">Before vs After Migration Impact</h3>
          {beforeAfterData.length > 0 ? (
            <div className="h-52">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={beforeAfterData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="metric" stroke="#94a3b8" fontSize={10} />
                  <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Bar dataKey="before" fill="#f43f5e" name="Before (%)" />
                  <Bar dataKey="after" fill="#10b981" name="After (%)" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Run a migration scenario to visualize before/after risk reduction and coverage.</p>
          )}
          {impact && (
            <p className="text-[11px] text-slate-400">
              Risk Reduction: <strong>{String(impact.risk_reduction_pct)}%</strong> | Est. Effort: <strong>{String(impact.estimated_total_effort_days)} days</strong> (simulated rule-based estimate)
            </p>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-cyan-300">Scenario Comparison &amp; Migration Waves</h3>
          {comparison.length > 0 ? (
            <div className="h-52">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={comparison}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="strategy" stroke="#94a3b8" fontSize={10} />
                  <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Bar dataKey="risk_reduction_pct" fill="#22d3ee" name="Risk Reduction %" />
                  <Bar dataKey="pqc_coverage_pct" fill="#10b981" name="PQC Coverage %" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="space-y-2 text-xs text-slate-300">
              {waves.map((w) => (
                <div key={String(w.wave)} className="flex justify-between rounded bg-slate-950/70 px-3 py-2 border border-slate-800">
                  <span>{String(w.label)}</span>
                  <span className="font-semibold text-cyan-300">{String(w.assets)} assets</span>
                </div>
              ))}
              {waves.length === 0 && <p className="text-slate-500">Simulate 2+ scenarios to compare strategies side-by-side.</p>}
            </div>
          )}
        </section>
      </div>

      {/* Dependency Graph Sample + Asset Plan */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-cyan-300">Digital Twin Dependency Nodes (Top 15)</h3>
          <div className="max-h-60 overflow-auto space-y-1 text-xs">
            {(graph.nodes || []).slice(0, 15).map((n) => (
              <div key={String(n.id)} className="flex items-center justify-between rounded bg-slate-950/60 px-2.5 py-1.5 border border-slate-800">
                <span className="text-slate-200 truncate">{String(n.label)}</span>
                <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300">
                  {String(n.category)} | {String(n.algorithm || n.quantum_class)}
                </span>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-cyan-300">Asset-Level Migration Plan ({scenarios.length} Saved Scenarios)</h3>
          <div className="max-h-60 overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-1">Asset</th>
                  <th>Current</th>
                  <th>Target</th>
                  <th>Wave</th>
                </tr>
              </thead>
              <tbody>
                {assetPlan.slice(0, 20).map((a) => (
                  <tr key={String(a.asset_id)} className="border-b border-slate-800/60 text-slate-300">
                    <td className="py-1 truncate max-w-[140px]">{String(a.name)}</td>
                    <td>{String(a.current_algorithm)}</td>
                    <td className="text-emerald-300">{String(a.target_algorithm)}</td>
                    <td>W{String(a.wave)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
