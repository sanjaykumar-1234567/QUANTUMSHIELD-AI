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

export function PolicyEnginePage() {
  const [templates, setTemplates] = useState<Array<Record<string, unknown>>>([]);
  const [policies, setPolicies] = useState<Array<Record<string, unknown>>>([]);
  const [evaluations, setEvaluations] = useState<Array<Record<string, unknown>>>([]);
  const [activeEval, setActiveEval] = useState<Record<string, unknown> | null>(null);
  const [whatIfResult, setWhatIfResult] = useState<Record<string, unknown> | null>(null);

  const [newName, setNewName] = useState("Enterprise PQC Governance v1");
  const [minRsaBits, setMinRsaBits] = useState(2048);
  const [requireHybrid, setRequireHybrid] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [tpl, pol, ev] = await Promise.all([
        api.getPolicyTemplates(),
        api.getPoliciesV2(),
        api.getPolicyEvaluationsV2(),
      ]);
      setTemplates(tpl.templates);
      setPolicies(pol.policies);
      setEvaluations(ev.evaluations);
      if (!activeEval && ev.evaluations.length > 0) {
        setActiveEval(ev.evaluations[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load policy engine");
    }
  }, [activeEval]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleCreateFromTemplate = async (tpl?: Record<string, unknown>) => {
    setError(null);
    try {
      const rules = tpl
        ? (tpl.rules as Record<string, unknown>)
        : {
            prohibited_algorithms: ["MD5", "SHA-1", "DES", "RC4", "RSA-1024"],
            min_rsa_bits: minRsaBits,
            require_hybrid_kex: requireHybrid,
            disallow_expired_certs: true,
          };
      const created = await api.createPolicyV2({
        name: tpl ? String(tpl.name) : newName,
        environment: tpl ? String(tpl.environment) : "enterprise_production",
        rules,
        is_active: true,
      });
      const evalRes = await api.evaluatePolicyV2(String(created.policy_id));
      setActiveEval(evalRes);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create/evaluate policy");
    }
  };

  const handleEvaluate = async (policyId: string) => {
    setError(null);
    try {
      const res = await api.evaluatePolicyV2(policyId);
      setActiveEval(res);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Policy evaluation failed");
    }
  };

  const handleToggle = async (p: Record<string, unknown>) => {
    setError(null);
    try {
      await api.updatePolicyV2(String(p.policy_id), { is_active: !p.is_active });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update policy");
    }
  };

  const handleWhatIf = async () => {
    setError(null);
    try {
      const baseId = policies.length > 0 ? String(policies[0].policy_id) : null;
      const res = await api.simulateWhatIfPolicy({
        name: `What-If (min_rsa=${minRsaBits}, hybrid=${requireHybrid})`,
        base_policy_id: baseId,
        proposed_rules: {
          prohibited_algorithms: ["MD5", "SHA-1", "DES", "RC4", "RSA-1024", ...(minRsaBits >= 3072 ? ["RSA-2048"] : [])],
          min_rsa_bits: minRsaBits,
          require_hybrid_kex: requireHybrid,
          disallow_expired_certs: true,
        },
      });
      setWhatIfResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "What-if simulation failed");
    }
  };

  const sevDist = (activeEval?.severity_distribution as Record<string, number>) || {};
  const sevData = Object.entries(sevDist).map(([severity, count]) => ({ severity, count }));
  const violations = (activeEval?.violations as Array<Record<string, unknown>>) || [];
  const simComp = (whatIfResult?.comparison as Record<string, unknown>) || null;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-slate-100">Crypto-Agility Policy Engine</h2>
        <p className="text-xs text-slate-400">
          Local cryptographic governance, versioned policy evaluation against discovered assets, and what-if compliance simulation.
          (Evaluates local inventory records only; does not enforce changes on external infrastructure.)
        </p>
      </div>

      {error && <div className="rounded border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-200">{error}</div>}

      {/* Templates & Builder */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">Create Policy or Apply Template</h3>
          <div className="flex flex-wrap gap-2 text-xs">
            {templates.map((t) => (
              <button key={String(t.template_id)} type="button" onClick={() => void handleCreateFromTemplate(t)} className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300">
                + {String(t.name)}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap gap-2 text-xs pt-2 border-t border-slate-800">
            <input value={newName} onChange={(e) => setNewName(e.target.value)} className="flex-1 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200" />
            <select value={minRsaBits} onChange={(e) => setMinRsaBits(Number(e.target.value))} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200">
              <option value={2048}>Min RSA 2048</option>
              <option value={3072}>Min RSA 3072</option>
            </select>
            <label className="flex items-center gap-1 text-slate-300">
              <input type="checkbox" checked={requireHybrid} onChange={(e) => setRequireHybrid(e.target.checked)} />
              Hybrid KEX
            </label>
            <button type="button" onClick={() => void handleCreateFromTemplate()} className="px-3 py-1 rounded bg-cyan-600 text-white font-medium">
              Create &amp; Evaluate
            </button>
            <button type="button" onClick={() => void handleWhatIf()} className="px-3 py-1 rounded bg-indigo-600 text-white font-medium">
              What-If Simulate
            </button>
          </div>
          {simComp && (
            <div className="rounded bg-slate-950/70 border border-indigo-700/50 p-2.5 text-xs text-slate-300">
              What-If vs <strong>{String(simComp.base_policy_name)}</strong>: Baseline{" "}
              <strong>{String(simComp.baseline_compliance_pct)}%</strong> → Proposed{" "}
              <strong>{String(simComp.proposed_compliance_pct)}%</strong> (New violations: {String(simComp.newly_detected_violations_count)})
            </div>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-cyan-300">
            Active Evaluation ({evaluations.length} History) — Compliance:{" "}
            {activeEval ? `${String(Math.round(Number(activeEval.compliance_ratio || 0) * 10000) / 100)}%` : "N/A"}
          </h3>
          {sevData.length > 0 ? (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={sevData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="severity" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Bar dataKey="count" fill="#f59e0b" name="Violations" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Evaluate a policy to view violation severity distribution.</p>
          )}
        </section>
      </div>

      {/* Policies List + Violations Table */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-cyan-300">Registered Policies ({policies.length})</h3>
          <div className="max-h-60 overflow-auto space-y-2 text-xs">
            {policies.map((p) => (
              <div key={String(p.policy_id)} className="flex items-center justify-between rounded bg-slate-950/60 p-2 border border-slate-800">
                <div>
                  <div className="font-medium text-slate-200">{String(p.name)} (v{String(p.version ?? 1)})</div>
                  <div className="text-[11px] text-slate-400">{String(p.environment)} | {p.is_active ? "Active" : "Inactive"}</div>
                </div>
                <div className="flex gap-1.5">
                  <button type="button" onClick={() => void handleEvaluate(String(p.policy_id))} className="px-2 py-1 rounded bg-emerald-600 text-white text-[11px]">
                    Evaluate
                  </button>
                  <button type="button" onClick={() => void handleToggle(p)} className="px-2 py-1 rounded bg-slate-800 text-slate-300 text-[11px]">
                    {p.is_active ? "Disable" : "Enable"}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-cyan-300">Violations &amp; Remediation ({violations.length})</h3>
          <div className="max-h-60 overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-1">Target</th>
                  <th>Rule</th>
                  <th>Severity</th>
                  <th>Remediation</th>
                </tr>
              </thead>
              <tbody>
                {violations.slice(0, 30).map((v, idx) => (
                  <tr key={`${String(v.target_id)}-${idx}`} className="border-b border-slate-800/60 text-slate-300">
                    <td className="py-1">{String(v.target_name || v.target_id)}</td>
                    <td>{String(v.rule)}</td>
                    <td className="text-amber-300">{String(v.severity)}</td>
                    <td className="text-slate-400">{String(v.recommended_remediation)}</td>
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
