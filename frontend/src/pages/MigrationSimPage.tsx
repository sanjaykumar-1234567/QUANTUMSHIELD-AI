import { useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../services/api";

const SAMPLE_CUSTOM_ASSETS = [
  { asset_name: "auth-gateway/tls.conf", algorithm: "X25519", criticality: "critical", dependencies_count: 4 },
  { asset_name: "payments-api/jwt_signer.py", algorithm: "RSA", criticality: "high", dependencies_count: 3 },
  { asset_name: "mobile-sdk/ecdsa.swift", algorithm: "ECC/ECDSA", criticality: "high", dependencies_count: 2 },
  { asset_name: "vault-storage/cipher.py", algorithm: "AES-128", criticality: "medium", dependencies_count: 1 },
];

export function MigrationSimPage() {
  const [strategy, setStrategy] = useState("phased");
  const [scenarios, setScenarios] = useState<Array<Record<string, unknown>>>([]);
  const [activeScenario, setActiveScenario] = useState<Record<string, unknown> | null>(null);
  const [useSampleIfEmpty, setUseSampleIfEmpty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const handleCompareAll = async (custom?: Array<Record<string, unknown>>) => {
    setBusy(true);
    setMsg(null);
    try {
      const res = await api.compareMigrationStrategies(custom);
      const valid = res.scenarios.filter((s) => s.status === "simulated");
      if (valid.length === 0) {
        setMsg(String(res.scenarios[0]?.message ?? "No discovered assets in SQLite yet."));
        setUseSampleIfEmpty(true);
      } else {
        setScenarios(valid);
        setActiveScenario(valid.find((s) => s.strategy === strategy) ?? valid[0]);
      }
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Simulation failed");
    } finally {
      setBusy(false);
    }
  };

  const chartData = scenarios.map((s) => ({
    strategy: String(s.strategy),
    effortDays: Number(s.estimated_effort_days ?? 0),
    residualRisk: Number(s.residual_risk_score ?? 0),
  }));

  const roadmap = (activeScenario?.roadmap as Array<Record<string, unknown>> | undefined) ?? [];

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Adaptive PQC Migration Simulator</h2>
          <p className="text-sm text-slate-400 mt-1">
            Dependency-aware migration priority, strategy comparison, and simulated effort/risk scenarios.
          </p>
        </div>
        <div className="flex gap-2">
          <select
            value={strategy}
            onChange={(e) => {
              setStrategy(e.target.value);
              const found = scenarios.find((s) => s.strategy === e.target.value);
              if (found) setActiveScenario(found);
            }}
            className="rounded bg-slate-900 border border-slate-700 px-3 py-1.5 text-xs text-slate-200"
          >
            <option value="no_migration">No Migration</option>
            <option value="immediate">Immediate Migration</option>
            <option value="phased">Phased Migration</option>
            <option value="hybrid_transition">Hybrid Transition</option>
          </select>
          <button
            type="button"
            disabled={busy}
            onClick={() => handleCompareAll()}
            className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white"
          >
            {busy ? "Simulating..." : "Simulate SQLite Inventory"}
          </button>
          {useSampleIfEmpty && (
            <button
              type="button"
              disabled={busy}
              onClick={() => handleCompareAll(SAMPLE_CUSTOM_ASSETS)}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
            >
              Simulate Explicit Sample Portfolio
            </button>
          )}
        </div>
      </header>

      <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200">
        <strong>Simulation Disclaimer:</strong> Effort days and risk scores are deterministic model-derived simulations,
        not measured financial or audit facts.
      </div>

      {msg && <p className="text-xs text-amber-300">{msg}</p>}

      {chartData.length > 0 && (
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="text-sm font-semibold text-white mb-3">Strategy Comparison: Effort (Days) vs. Residual Risk</h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="strategy" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Legend />
                <Bar dataKey="effortDays" name="Est. Effort (Days)" fill="#22d3ee" />
                <Bar dataKey="residualRisk" name="Residual Risk Score" fill="#f43f5e" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {roadmap.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 overflow-x-auto">
          <h3 className="text-sm font-semibold text-white mb-3">
            Dependency-Aware Roadmap ({String(activeScenario?.strategy)} — {String(activeScenario?.data_source)})
          </h3>
          <table className="w-full text-xs text-left">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">Asset</th>
                <th className="py-2 pr-3">Current</th>
                <th className="py-2 pr-3">Recommended PQC Target</th>
                <th className="py-2 pr-3">Wave</th>
                <th className="py-2 pr-3">Priority</th>
                <th className="py-2 pr-3">Effort (d)</th>
                <th className="py-2 pr-3">Risk (Before &rarr; After)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {roadmap.map((r, i) => (
                <tr key={i}>
                  <td className="py-2 pr-3 font-medium text-slate-200">{String(r.asset_name)}</td>
                  <td className="py-2 pr-3 text-rose-300">{String(r.current_algorithm)}</td>
                  <td className="py-2 pr-3 text-emerald-300">{String(r.recommended_target)}</td>
                  <td className="py-2 pr-3 text-cyan-300">{String(r.migration_wave)}</td>
                  <td className="py-2 pr-3">{String(r.priority_score)}</td>
                  <td className="py-2 pr-3">{String(r.estimated_effort_days)}</td>
                  <td className="py-2 pr-3">{String(r.before_risk_score)} &rarr; {String(r.after_risk_score)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
