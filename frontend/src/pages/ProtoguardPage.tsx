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

export function ProtoguardPage() {
  const [caps, setCaps] = useState<Record<string, unknown> | null>(null);
  const [profiles, setProfiles] = useState<Array<Record<string, unknown>>>([]);
  const [experiments, setExperiments] = useState<Record<string, unknown> | null>(null);
  const [enterpriseCtx, setEnterpriseCtx] = useState<Record<string, unknown> | null>(null);

  const [selectedAlg, setSelectedAlg] = useState("X25519+ML-KEM-768");
  const [reps, setReps] = useState(20);
  const [profileName, setProfileName] = useState("regional_network");
  const [mtuBytes, setMtuBytes] = useState(1500);
  const [certChainBytes, setCertChainBytes] = useState(3200);
  const [lossRate, setLossRate] = useState(0.002);

  const [execResult, setExecResult] = useState<Record<string, unknown> | null>(null);
  const [benchResult, setBenchResult] = useState<Record<string, unknown> | null>(null);
  const [simResult, setSimResult] = useState<Record<string, unknown> | null>(null);
  const [netCompare, setNetCompare] = useState<Record<string, unknown> | null>(null);
  const [compatResult, setCompatResult] = useState<Record<string, unknown> | null>(null);
  const [recResult, setRecResult] = useState<Record<string, unknown> | null>(null);
  const [threatScenario, setThreatScenario] = useState("hndl");
  const [threatResult, setThreatResult] = useState<Record<string, unknown> | null>(null);
  const [conformanceResult, setConformanceResult] = useState<Record<string, unknown> | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [c, p, e, ent] = await Promise.all([
        api.getProtoguardCapabilities(),
        api.getProtoguardProfiles(),
        api.getProtoguardExperiments(),
        api.getProtoguardEnterprise(),
      ]);
      setCaps(c);
      setProfiles(p.profiles);
      setExperiments(e);
      setEnterpriseCtx(ent);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load PROTOGUARD data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleExecute = async () => {
    setError(null);
    try {
      const res = await api.executeProtoguardKex(selectedAlg);
      setExecResult(res);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Execution failed");
    }
  };

  const handleBenchmark = async () => {
    setError(null);
    try {
      const res = await api.benchmarkProtoguard(selectedAlg, reps, 3);
      setBenchResult(res);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Benchmark failed");
    }
  };

  const handleSimulate = async () => {
    setError(null);
    try {
      const [sim, cmp] = await Promise.all([
        api.simulateProtoguardHandshake({
          algorithm: selectedAlg,
          profile_name: profileName,
          mtu_bytes: mtuBytes,
          cert_chain_bytes: certChainBytes,
          loss_rate: lossRate,
        }),
        api.compareProtoguardNetwork({
          profile_name: profileName,
          mtu_bytes: mtuBytes,
          loss_rate: lossRate,
        }),
      ]);
      setSimResult(sim);
      setNetCompare(cmp);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed");
    }
  };

  const handleCompatAndRecommend = async () => {
    setError(null);
    try {
      const [compat, rec] = await Promise.all([
        api.assessProtoguardCompat({
          algorithm: selectedAlg,
          mtu_bytes: mtuBytes,
          cert_algorithm: "ML-DSA-65",
        }),
        api.recommendProtoguard(),
      ]);
      setCompatResult(compat);
      setRecResult(rec);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Compatibility / recommendation failed");
    }
  };

  const handleLinkAsset = async (assetId: string) => {
    const refId = String(execResult?.experiment_id || simResult?.sim_id || "manual-protoguard-review");
    try {
      const updated = await api.linkProtoguardEnterprise(assetId, refId, `Linked ${selectedAlg}`);
      setEnterpriseCtx(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to link asset");
    }
  };

  const algMatrix = ((caps?.algorithms as Array<Record<string, unknown>>) || []);
  const netChartData = useMemo(() => {
    const rows = ((netCompare?.comparisons as Array<Record<string, unknown>>) || []);
    return rows.map((r) => ({
      algorithm: String(r.algorithm),
      total_ms: Number(((r.latency_breakdown_ms as Record<string, unknown>)?.total_modelled_ms) || 0),
      wire_bytes: Number(((r.sizes as Record<string, unknown>)?.wire_bytes) || 0),
      packets: Number(((r.transport_model as Record<string, unknown>)?.packet_count) || 0),
    }));
  }, [netCompare]);

  const benchChartData = useMemo(() => {
    const ops = ((benchResult?.operations as Array<Record<string, unknown>>) || []);
    return ops.map((o) => ({
      operation: String(o.operation),
      median_ms: Number(o.median_ms || 0),
      mean_ms: Number(o.mean_ms || 0),
    }));
  }, [benchResult]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-100">PROTOGUARD: Protocol & Network Intelligence</h2>
          <p className="text-sm text-slate-400">
            Classical, PQC, and hybrid key establishment, operation benchmarking, transparent wire/MTU modeling, and enterprise integration.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a
            href={api.getProtoguardExportUrl("json")}
            className="px-2.5 py-1.5 rounded bg-slate-800 border border-slate-700 text-xs text-slate-200 hover:bg-slate-700"
          >
            Export JSON
          </a>
          <a
            href={api.getProtoguardExportUrl("csv")}
            className="px-2.5 py-1.5 rounded bg-slate-800 border border-slate-700 text-xs text-slate-200 hover:bg-slate-700"
          >
            Export CSV
          </a>
          <a
            href={api.getProtoguardExportUrl("pdf")}
            className="px-2.5 py-1.5 rounded bg-cyan-600 text-xs font-medium text-white hover:bg-cyan-500"
          >
            Export PDF
          </a>
        </div>
      </div>

      {error && (
        <div className="rounded border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>
      )}

      {/* 1. Overview & Capability Matrix */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-cyan-300">1. Protocol Capability Matrix</h3>
          <span className="text-xs text-slate-400">
            liboqs: <strong>{String(caps?.liboqs_version || "Unavailable")}</strong> | KDF:{" "}
            <code className="text-cyan-300">{String(caps?.kdf_construction || "HKDF-SHA256")}</code>
          </span>
        </div>
        <p className="text-[11px] text-amber-300/90">{String(caps?.standards_disclaimer || "")}</p>
        <div className="overflow-auto rounded border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400">
              <tr>
                <th className="p-2">Algorithm</th>
                <th className="p-2">Kind</th>
                <th className="p-2">Standard</th>
                <th className="p-2">PK (B)</th>
                <th className="p-2">CT/Share (B)</th>
                <th className="p-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {algMatrix.map((a) => (
                <tr key={String(a.algorithm)} className="hover:bg-slate-800/40">
                  <td className="p-2 font-mono text-slate-100">{String(a.algorithm)}</td>
                  <td className="p-2 text-slate-300">{String(a.kind)}</td>
                  <td className="p-2 text-slate-400">{String(a.standard_ref)}</td>
                  <td className="p-2 text-cyan-300">{String(a.public_key_bytes)}</td>
                  <td className="p-2 text-cyan-300">{String(a.ciphertext_bytes)}</td>
                  <td className="p-2">
                    <span
                      className={`px-2 py-0.5 rounded text-[11px] ${
                        a.supported ? "bg-emerald-500/15 text-emerald-300" : "bg-amber-500/15 text-amber-300"
                      }`}
                    >
                      {a.supported ? "Supported" : "Unavailable"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* 2. Lab Execution & 3. Operation Benchmarking */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">2. Classical vs PQC vs Hybrid Lab</h3>
            <button
              type="button"
              onClick={() => void handleExecute()}
              disabled={loading}
              className="px-3 py-1 rounded bg-cyan-600 text-xs font-medium text-white hover:bg-cyan-500"
            >
              Execute & Verify
            </button>
          </div>
          <select
            value={selectedAlg}
            onChange={(e) => setSelectedAlg(e.target.value)}
            className="w-full rounded bg-slate-950 border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200"
          >
            {algMatrix.map((a) => (
              <option key={String(a.algorithm)} value={String(a.algorithm)}>
                {String(a.algorithm)} ({String(a.kind)})
              </option>
            ))}
          </select>
          {execResult ? (
            <div className="space-y-2 text-xs text-slate-300">
              <p>
                Supported: <strong>{String(execResult.supported)}</strong> | Shared Secret:{" "}
                <strong className="text-emerald-300">{String(execResult.shared_secret_verified)}</strong> | Tamper Rejected:{" "}
                <strong className="text-emerald-300">{String(execResult.tamper_rejected)}</strong> | Malformed Rejected:{" "}
                <strong className="text-emerald-300">{String(execResult.malformed_rejected)}</strong>
              </p>
              <p>
                Total Crypto Latency: <strong className="text-cyan-300">{String(execResult.crypto_latency_ms)} ms</strong> | Provenance:{" "}
                <code>{String(execResult.provenance)}</code>
              </p>
              <pre className="text-[11px] bg-slate-950 p-2 rounded overflow-auto">
                {JSON.stringify(execResult.timings_ms || execResult.limitation_reason, null, 2)}
              </pre>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Execute a live key-establishment run to verify shared-secret equality and tamper rejection.</p>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">3. Operation-Level Benchmarking</h3>
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={5}
                max={200}
                value={reps}
                onChange={(e) => setReps(Number(e.target.value))}
                className="w-20 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-xs text-slate-200"
              />
              <button
                type="button"
                onClick={() => void handleBenchmark()}
                className="px-3 py-1 rounded bg-emerald-600 text-xs font-medium text-white hover:bg-emerald-500"
              >
                Run Benchmark
              </button>
            </div>
          </div>
          {benchChartData.length > 0 ? (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={benchChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="operation" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Bar dataKey="median_ms" fill="#22d3ee" name="Median (ms)" />
                  <Bar dataKey="mean_ms" fill="#10b981" name="Mean (ms)" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Run a benchmark (repetitions &ge; 20 enables P95/P99 latency percentiles).</p>
          )}
        </section>
      </div>

      {/* 4. Handshake Simulation & 5. Network Scenario Intelligence */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-cyan-300">4 & 5. Handshake Simulation & Network Scenario Comparison</h3>
          <button
            type="button"
            onClick={() => void handleSimulate()}
            className="px-3 py-1.5 rounded bg-cyan-600 text-xs font-medium text-white hover:bg-cyan-500"
          >
            Simulate & Compare Scenarios
          </button>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          <select
            value={profileName}
            onChange={(e) => setProfileName(e.target.value)}
            className="rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-200"
          >
            {profiles.map((p) => (
              <option key={String(p.profile_name)} value={String(p.profile_name)}>
                {String(p.label)} ({String(p.rtt_ms)}ms)
              </option>
            ))}
          </select>
          <input
            type="number"
            value={mtuBytes}
            onChange={(e) => setMtuBytes(Number(e.target.value))}
            className="rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-200"
            title="MTU Bytes"
          />
          <input
            type="number"
            value={certChainBytes}
            onChange={(e) => setCertChainBytes(Number(e.target.value))}
            className="rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-200"
            title="Cert Chain Bytes"
          />
          <input
            type="number"
            step="0.001"
            value={lossRate}
            onChange={(e) => setLossRate(Number(e.target.value))}
            className="rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-200"
            title="Loss Rate (0.0 - 0.5)"
          />
        </div>
        {simResult && (
          <div className="text-xs text-slate-300 bg-slate-950/60 p-3 rounded border border-slate-800">
            <strong>{String(simResult.algorithm)}</strong> ({String(simResult.profile_label)}) — Crypto Payload:{" "}
            <strong>{String((simResult.sizes as Record<string, unknown>).crypto_payload_bytes)} B</strong> | Wire:{" "}
            <strong>{String((simResult.sizes as Record<string, unknown>).wire_bytes)} B</strong> | Packets:{" "}
            <strong>{String((simResult.transport_model as Record<string, unknown>).packet_count)}</strong> | Total Modelled:{" "}
            <strong className="text-cyan-300">{String((simResult.latency_breakdown_ms as Record<string, unknown>).total_modelled_ms)} ms</strong>
          </div>
        )}
        {netChartData.length > 0 && (
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={netChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="algorithm" stroke="#94a3b8" fontSize={10} />
                <YAxis stroke="#94a3b8" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Bar dataKey="total_ms" fill="#38bdf8" name="Total Modelled (ms)" />
                <Bar dataKey="packets" fill="#f59e0b" name="Packets" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </section>

      {/* 6. Compatibility & 7. AI Recommendation */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">6 & 7. Compatibility & AI Protocol Recommendation</h3>
            <button
              type="button"
              onClick={() => void handleCompatAndRecommend()}
              className="px-3 py-1 rounded bg-amber-600 text-xs font-medium text-white hover:bg-amber-500"
            >
              Assess & Recommend
            </button>
          </div>
          {compatResult && (
            <div className="text-xs space-y-1 text-slate-300 bg-slate-950/60 p-3 rounded border border-slate-800">
              <p>Compatibility Status: <strong className="text-amber-300">{String(compatResult.status)}</strong></p>
              <p>{String(compatResult.remediation)}</p>
            </div>
          )}
          {recResult && (
            <div className="text-xs space-y-1 text-slate-300 bg-slate-950/60 p-3 rounded border border-slate-800">
              <p>
                Recommendation Status: <strong>{String(recResult.status)}</strong> | Winner:{" "}
                <strong className="text-emerald-300">{String(recResult.recommended_algorithm || "None (run >=2 benchmarks)")}</strong>
              </p>
              <p className="text-[11px] text-slate-400">{String(recResult.limitations)}</p>
            </div>
          )}
        </section>

        {/* 8. Enterprise Integration */}
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">8. Enterprise Protocol Integration (Phase 5.6)</h3>
          <p className="text-xs text-slate-400">
            Protocol-relevant assets: <strong>{String(enterpriseCtx?.affected_assets_count ?? 0)}</strong> | Linked assessments:{" "}
            <strong>{String(enterpriseCtx?.links_count ?? 0)}</strong>
          </p>
          <div className="max-h-40 overflow-auto rounded border border-slate-800 divide-y divide-slate-800 text-xs">
            {((enterpriseCtx?.affected_assets as Array<Record<string, unknown>>) || []).slice(0, 15).map((a) => (
              <div key={String(a.asset_id)} className="p-2 flex items-center justify-between gap-2">
                <span className="truncate text-slate-200">{String(a.asset_name)} ({String(a.algorithm)})</span>
                <button
                  type="button"
                  onClick={() => void handleLinkAsset(String(a.asset_id))}
                  className="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300 hover:bg-cyan-500/30 shrink-0"
                >
                  Link {selectedAlg}
                </button>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* 9. Experiment History */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
        <h3 className="text-sm font-semibold text-cyan-300">9. Persisted Protocol Benchmarks & History</h3>
        <p className="text-xs text-slate-400">
          Benchmarks: <strong>{String(((experiments?.benchmarks as unknown[]) || []).length)}</strong> | Simulations:{" "}
          <strong>{String(((experiments?.simulations as unknown[]) || []).length)}</strong> | Compatibility Checks:{" "}
          <strong>{String(((experiments?.compatibility as unknown[]) || []).length)}</strong>
        </p>
      </section>

      {/* 10 & 11. Cryptographic Attack Simulation Lab & PQC Interoperability/Conformance Lab */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-cyan-300">10. Cryptographic Attack Simulation Lab</h3>
            <div className="flex gap-2 text-xs">
              <select value={threatScenario} onChange={(e) => setThreatScenario(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200">
                <option value="hndl">Harvest-Now-Decrypt-Later (HNDL)</option>
                <option value="shor">Shor&apos;s Algorithm Impact</option>
                <option value="grover">Grover&apos;s Algorithm Impact</option>
                <option value="downgrade_tamper">Downgrade / Tamper Resilience</option>
              </select>
              <button
                type="button"
                onClick={() => void api.simulateCryptoThreat({ scenario: threatScenario }).then(setThreatResult)}
                className="px-2.5 py-1 rounded bg-amber-600 hover:bg-amber-500 text-white font-medium"
              >
                Simulate Threat
              </button>
            </div>
          </div>
          {threatResult ? (
            <div className="space-y-1.5 text-xs text-slate-300">
              <p>
                Baseline Risk: <strong className="text-rose-400">{String(threatResult.baseline_risk_score)}</strong> → Mitigated Risk:{" "}
                <strong className="text-emerald-400">{String(threatResult.mitigated_risk_score)}</strong> (Reduction:{" "}
                <strong>{String(threatResult.risk_reduction_pct)}%</strong>)
              </p>
              <p className="text-slate-300">{String(threatResult.summary)}</p>
              <p className="text-[11px] text-slate-400">{String(threatResult.disclaimer)}</p>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Run a safe, isolated cryptographic threat model to compare classical baseline vs PQC-mitigated risk.</p>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-cyan-300">11. PQC Interoperability &amp; Conformance Lab</h3>
            <button
              type="button"
              onClick={() => void api.runPqcConformanceCheck().then(setConformanceResult)}
              className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-xs text-white font-medium"
            >
              Run Functional Checks
            </button>
          </div>
          {conformanceResult ? (
            <div className="space-y-2 text-xs">
              <p className="text-slate-300">
                Passed: <strong className="text-emerald-300">{String(conformanceResult.passed_count)}</strong> /{" "}
                <strong>{String(conformanceResult.total_checked)}</strong> | liboqs:{" "}
                <code>{String(conformanceResult.liboqs_version || "Unavailable")}</code>
              </p>
              <div className="max-h-36 overflow-auto space-y-1">
                {((conformanceResult.checks as Array<Record<string, unknown>>) || []).map((c) => (
                  <div key={String(c.algorithm)} className="flex justify-between rounded bg-slate-950/60 px-2 py-1 border border-slate-800">
                    <span className="text-slate-200">{String(c.algorithm)} ({String(c.kind)})</span>
                    <span className={c.functional_pass ? "text-emerald-400" : "text-amber-400"}>
                      {c.functional_pass ? "PASS" : "UNAVAILABLE"}
                    </span>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-slate-400">{String(conformanceResult.disclaimer)}</p>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Execute live local KEM + signature round-trip &amp; tamper-rejection checks (not formal NIST CAVP certification).</p>
          )}
        </section>
      </div>
    </div>
  );
}
