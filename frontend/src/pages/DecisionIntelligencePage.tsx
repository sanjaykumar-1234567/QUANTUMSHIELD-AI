import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from "recharts";
import { api } from "../services/api";

const SAMPLE_WHAT_IF_ASSETS = [
  { asset_name: "edge-gateway/tls", algorithm: "X25519", criticality: "critical", dependencies_count: 4 },
  { asset_name: "auth-service/jwt", algorithm: "RSA", criticality: "high", dependencies_count: 3 },
  { asset_name: "mobile-client/sig", algorithm: "ECC/ECDSA", criticality: "medium", dependencies_count: 2 },
];

export function DecisionIntelligencePage() {
  // 1. Recommendation Studio state
  const [opCat, setOpCat] = useState("signature");
  const [pref, setPref] = useState("pqc");
  const [minNist, setMinNist] = useState(1);
  const [maxLatency, setMaxLatency] = useState<string>("");
  const [maxArtifact, setMaxArtifact] = useState<string>("");
  const [recResult, setRecResult] = useState<Record<string, unknown> | null>(null);
  const [recHistory, setRecHistory] = useState<Array<Record<string, unknown>>>([]);

  // 2. Multi-Objective Optimizer state
  const [wLatency, setWLatency] = useState(0.25);
  const [wQuantum, setWQuantum] = useState(0.35);
  const [wArtifact, setWArtifact] = useState(0.25);
  const [optResult, setOptResult] = useState<Record<string, unknown> | null>(null);

  // 3. Crypto-Agility state
  const [agility, setAgility] = useState<Record<string, unknown> | null>(null);

  // 4. What-If Migration state
  const [whatIfStrategy, setWhatIfStrategy] = useState("phased");
  const [maxEffort, setMaxEffort] = useState<string>("18");
  const [whatIfResult, setWhatIfResult] = useState<Record<string, unknown> | null>(null);

  // 5. Protocol Trade-Off state
  const [mtuBytes, setMtuBytes] = useState(1500);
  const [rttMs, setRttMs] = useState(25);
  const [protoResult, setProtoResult] = useState<Record<string, unknown> | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refreshHistory = () => {
    api.getRecommendations().then((r) => setRecHistory(r.recommendations)).catch(() => {});
    api.getLatestAgility().then(setAgility).catch(() => {});
  };

  useEffect(() => {
    refreshHistory();
  }, []);

  const handleRecommend = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.recommendAlgorithm({
        operation_category: opCat,
        preference: pref,
        min_nist_level: minNist,
        max_latency_ms: maxLatency ? Number(maxLatency) : null,
        max_artifact_bytes: maxArtifact ? Number(maxArtifact) : null,
      });
      setRecResult(res);
      refreshHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Recommendation failed");
    } finally {
      setBusy(false);
    }
  };

  const handleOptimize = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.optimizeCandidates({
        operation_category: opCat === "hashing" ? "signature" : opCat,
        weights: { latency: wLatency, quantum_safety: wQuantum, artifact_size: wArtifact, pubkey_size: 0.1, complexity: 0.05 },
      });
      setOptResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Optimization failed");
    } finally {
      setBusy(false);
    }
  };

  const handleWhatIf = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.runMigrationWhatIf({
        strategy: whatIfStrategy,
        max_effort_days: maxEffort ? Number(maxEffort) : null,
      });
      if (res.status === "no_inventory") {
        const sampleRes = await api.runMigrationWhatIf({
          strategy: whatIfStrategy,
          max_effort_days: maxEffort ? Number(maxEffort) : null,
          custom_assets: SAMPLE_WHAT_IF_ASSETS,
        });
        setWhatIfResult(sampleRes);
      } else {
        setWhatIfResult(res);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "What-if simulation failed");
    } finally {
      setBusy(false);
    }
  };

  const handleProtoTradeoff = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.analyzeProtocolTradeoffs({ mtu_bytes: mtuBytes, simulated_rtt_ms: rttMs });
      setProtoResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Protocol trade-off failed");
    } finally {
      setBusy(false);
    }
  };

  const optCandidates = (optResult?.candidates as Array<Record<string, unknown>> | undefined) ?? [];
  const paretoPts = optCandidates.filter((c) => c.is_pareto_optimal);
  const dominatedPts = optCandidates.filter((c) => !c.is_pareto_optimal);
  const agilityDims = (agility?.dimensions as Record<string, number | null> | undefined) ?? {};
  const agilityChart = Object.entries(agilityDims)
    .filter(([, v]) => v !== null)
    .map(([dim, val]) => ({ dimension: dim, score: val }));
  const protoComps = ((protoResult?.comparisons as Array<Record<string, unknown>> | undefined) ?? []).filter((c) => c.supported);
  const recTop = recResult?.recommended as Record<string, unknown> | null | undefined;
  const recRejected = (recResult?.rejected_candidates as Array<Record<string, unknown>> | undefined) ?? [];

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-semibold text-white">Decision Intelligence Engine</h2>
        <p className="text-sm text-slate-400 mt-1">
          Explainable algorithm selection, Pareto-front optimization, crypto-agility readiness, and what-if migration planning.
        </p>
      </header>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-3 text-xs text-rose-200">{error}</div>
      )}

      {/* 1. Algorithm Recommendation Studio */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-4">
        <h3 className="text-sm font-semibold text-white">1. Algorithm Recommendation Studio</h3>
        <div className="flex flex-wrap gap-3 text-xs items-end">
          <label className="space-y-1 text-slate-400">
            <span>Category</span>
            <select value={opCat} onChange={(e) => setOpCat(e.target.value)} className="block rounded bg-slate-950 border border-slate-700 px-2.5 py-1.5 text-slate-100">
              <option value="signature">Digital Signatures (ML-DSA/SLH-DSA/ECDSA/RSA)</option>
              <option value="kem_or_kex">Key Encapsulation (ML-KEM/X25519)</option>
              <option value="symmetric_aead">Symmetric AEAD (AES-GCM)</option>
              <option value="hashing">Hashing (SHA-256/SHA3-256)</option>
            </select>
          </label>
          <label className="space-y-1 text-slate-400">
            <span>Preference</span>
            <select value={pref} onChange={(e) => setPref(e.target.value)} className="block rounded bg-slate-950 border border-slate-700 px-2.5 py-1.5 text-slate-100">
              <option value="pqc">PQC</option>
              <option value="hybrid">Hybrid</option>
              <option value="classical">Classical</option>
              <option value="any">Any</option>
            </select>
          </label>
          <label className="space-y-1 text-slate-400">
            <span>Min NIST Level</span>
            <input type="number" min={1} max={5} value={minNist} onChange={(e) => setMinNist(Number(e.target.value))} className="block w-20 rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-100" />
          </label>
          <label className="space-y-1 text-slate-400">
            <span>Max Latency (ms)</span>
            <input type="number" placeholder="optional" value={maxLatency} onChange={(e) => setMaxLatency(e.target.value)} className="block w-24 rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-100" />
          </label>
          <label className="space-y-1 text-slate-400">
            <span>Max Sig/CT (B)</span>
            <input type="number" placeholder="optional" value={maxArtifact} onChange={(e) => setMaxArtifact(e.target.value)} className="block w-24 rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-slate-100" />
          </label>
          <button type="button" disabled={busy} onClick={handleRecommend} className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 font-medium text-white">
            Recommend Algorithm
          </button>
        </div>

        {recResult && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
            <div className="rounded border border-slate-800 bg-slate-950/70 p-3 space-y-2">
              <div className="font-semibold text-emerald-400">
                Recommended: {recTop ? `${String(recTop.algorithm)} (${String(recTop.standard_ref)})` : "No candidate satisfied all constraints"}
              </div>
              {recTop && (
                <div className="text-slate-300">
                  Evidence: <span className="text-cyan-300">{String(recResult.evidence_level)}</span> | Latency:{" "}
                  {String(recTop.latency_ms ?? "N/A")} ms | Artifact: {String(recTop.artifact_bytes)} B
                </div>
              )}
              <ul className="list-disc list-inside text-slate-400 space-y-0.5">
                {((recResult.reasons as string[] | undefined) ?? []).map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </div>

            <div className="rounded border border-slate-800 bg-slate-950/70 p-3 space-y-1">
              <div className="font-semibold text-amber-300">Rejected Candidates ({recRejected.length})</div>
              {recRejected.slice(0, 4).map((rj, i) => (
                <div key={i} className="text-slate-400">
                  <span className="text-slate-200">{String(rj.algorithm)}:</span>{" "}
                  {(rj.rejection_reasons as string[]).join("; ")}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* 2. Multi-Objective Optimization & Pareto Front */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-white">2. Multi-Objective Optimization &amp; Pareto-Front Laboratory</h3>
          <button type="button" disabled={busy} onClick={handleOptimize} className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white">
            Compute Pareto Front
          </button>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs text-slate-300">
          <label>Latency Weight ({wLatency}): <input type="range" min={0} max={1} step={0.05} value={wLatency} onChange={(e) => setWLatency(Number(e.target.value))} className="w-full" /></label>
          <label>Quantum Safety Weight ({wQuantum}): <input type="range" min={0} max={1} step={0.05} value={wQuantum} onChange={(e) => setWQuantum(Number(e.target.value))} className="w-full" /></label>
          <label>Artifact Size Weight ({wArtifact}): <input type="range" min={0} max={1} step={0.05} value={wArtifact} onChange={(e) => setWArtifact(Number(e.target.value))} className="w-full" /></label>
        </div>

        {optCandidates.length > 0 && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <ScatterChart>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" dataKey="artifact_bytes" name="Artifact (B)" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                  <YAxis type="number" dataKey="latency_ms" name="Latency (ms)" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                  <ZAxis dataKey="algorithm" name="Algorithm" />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Legend />
                  <Scatter name="Pareto-Optimal" data={paretoPts} fill="#34d399" />
                  <Scatter name="Dominated" data={dominatedPts} fill="#94a3b8" />
                </ScatterChart>
              </ResponsiveContainer>
            </div>
            <div className="overflow-x-auto text-xs">
              <table className="w-full text-left">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr><th className="py-1 pr-2">Algorithm</th><th className="py-1 pr-2">Score</th><th className="py-1 pr-2">Pareto</th><th className="py-1 pr-2">Latency</th><th className="py-1 pr-2">Origin</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {optCandidates.map((c) => (
                    <tr key={String(c.algorithm)}>
                      <td className="py-1 pr-2 text-slate-200 font-medium">{String(c.algorithm)}</td>
                      <td className="py-1 pr-2 text-cyan-300">{String(c.weighted_score)}</td>
                      <td className="py-1 pr-2">{c.is_pareto_optimal ? <span className="text-emerald-400">Yes</span> : "No"}</td>
                      <td className="py-1 pr-2">{String(c.latency_ms)} ms</td>
                      <td className="py-1 pr-2 text-slate-400">{String(c.evidence_origin)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* 3. Crypto-Agility & 4. Migration What-If */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">3. Crypto-Agility Assessment</h3>
            <button type="button" disabled={busy} onClick={() => api.assessAgility().then(setAgility)} className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200">
              Re-Assess Agility
            </button>
          </div>
          {agility && (
            <div className="text-xs space-y-2">
              <div className="text-slate-300">
                Readiness: <span className="text-cyan-300 font-semibold">{agility.readiness_score !== null ? String(agility.readiness_score) : "N/A (Empty Inventory)"}</span> |
                Coverage: {String(agility.inventory_coverage)} items | Confidence: <span className="text-amber-300">{String(agility.confidence_level)}</span>
              </div>
              {agilityChart.length > 0 && (
                <div className="h-44">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={agilityChart}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis dataKey="dimension" tick={{ fill: "#94a3b8", fontSize: 9 }} />
                      <YAxis domain={[0, 100]} tick={{ fill: "#94a3b8", fontSize: 10 }} />
                      <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                      <Bar dataKey="score" fill="#22d3ee" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white">4. Migration What-If Intelligence (Simulated)</h3>
          <div className="flex flex-wrap gap-2 text-xs">
            <select value={whatIfStrategy} onChange={(e) => setWhatIfStrategy(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-100">
              <option value="phased">Phased</option>
              <option value="hybrid_transition">Hybrid Transition</option>
              <option value="immediate">Immediate</option>
              <option value="no_migration">No Migration</option>
            </select>
            <input type="number" value={maxEffort} onChange={(e) => setMaxEffort(e.target.value)} placeholder="Max effort days" className="w-28 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-100" />
            <button type="button" disabled={busy} onClick={handleWhatIf} className="px-3 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-medium">
              Run What-If
            </button>
          </div>
          {whatIfResult && (
            <div className="text-xs text-slate-300 space-y-1">
              <div>
                Effort: {String(whatIfResult.estimated_effort_days)} days (range{" "}
                {JSON.stringify(whatIfResult.effort_uncertainty_range_days)}) | Residual Risk:{" "}
                {String(whatIfResult.residual_risk_score)}
              </div>
              <div className="text-[11px] text-amber-300/90">{String(whatIfResult.simulation_disclaimer)}</div>
            </div>
          )}
        </section>
      </div>

      {/* 5. Protocol Trade-Offs & 6. Recommendation History */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-white">5. Protocol &amp; Network Trade-Off Analysis</h3>
          <div className="flex items-center gap-2 text-xs">
            <label className="text-slate-300">MTU: <input type="number" value={mtuBytes} onChange={(e) => setMtuBytes(Number(e.target.value))} className="w-20 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-100" /></label>
            <label className="text-slate-300">RTT (ms): <input type="number" value={rttMs} onChange={(e) => setRttMs(Number(e.target.value))} className="w-16 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-100" /></label>
            <button type="button" disabled={busy} onClick={handleProtoTradeoff} className="px-3 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-medium">Analyze</button>
          </div>
        </div>
        {protoComps.length > 0 && (
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={protoComps}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="label" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Legend />
                <Bar dataKey="handshake_total_bytes" name="Est. Handshake (B)" fill="#22d3ee" />
                <Bar dataKey="tcp_segments" name="TCP Segments" fill="#f59e0b" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </section>

      {recHistory.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-white">6. Explainable Recommendation History ({recHistory.length})</h3>
          <ul className="space-y-1 text-xs text-slate-300">
            {recHistory.slice(0, 5).map((r) => (
              <li key={String(r.recommendation_id)} className="flex justify-between border-b border-slate-800/60 py-1">
                <span>{String(r.operation_category)} ({String(r.preference)}) &rarr; <strong className="text-emerald-400">{String((r.recommended as Record<string, unknown>)?.algorithm ?? "None")}</strong></span>
                <span className="text-cyan-300">{String(r.evidence_level)}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
