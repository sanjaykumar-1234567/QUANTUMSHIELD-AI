import { useEffect, useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../services/api";
import type { BenchmarkRunResponse, PqcCapabilities } from "../types/api";

const ALL_ALGOS = [
  "RSA-2048",
  "ECDSA-P256",
  "X25519",
  "AES-256-GCM",
  "ML-KEM-512",
  "ML-KEM-768",
  "ML-KEM-1024",
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
  "SLH-DSA-SHA2-128s",
  "SLH-DSA-SHA2-128f",
];

export function BenchmarkLabPage({ capabilities }: { capabilities: PqcCapabilities | null }) {
  const [selected, setSelected] = useState<string[]>([
    "RSA-2048",
    "ECDSA-P256",
    "X25519",
    "AES-256-GCM",
    "ML-KEM-768",
    "ML-DSA-65",
  ]);
  const [primitiveFilter, setPrimitiveFilter] = useState<string>("all");
  const [repetitions, setRepetitions] = useState(10);
  const [warmup, setWarmup] = useState(2);
  const [running, setRunning] = useState(false);
  const [runs, setRuns] = useState<BenchmarkRunResponse[]>([]);
  const [activeRun, setActiveRun] = useState<BenchmarkRunResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getBenchmarkRuns(10)
      .then((res) => {
        setRuns(res.runs);
        if (res.runs.length > 0) setActiveRun(res.runs[0]);
      })
      .catch(() => {});
  }, []);

  const toggleAlgo = (algo: string) => {
    setSelected((prev) => (prev.includes(algo) ? prev.filter((a) => a !== algo) : [...prev, algo]));
  };

  const handleRun = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await api.runBenchmark(selected, repetitions, warmup);
      setActiveRun(res);
      setRuns((prev) => [res, ...prev]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Benchmark failed");
    } finally {
      setRunning(false);
    }
  };

  const filteredMeasurements = useMemo(() => {
    const list = activeRun?.measurements ?? [];
    if (primitiveFilter === "all") return list;
    return list.filter((m) => m.primitive_type === primitiveFilter);
  }, [activeRun, primitiveFilter]);

  const chartData = filteredMeasurements
    .filter((m) => m.supported && m.mean_ms !== null)
    .map((m) => ({
      name: `${m.algorithm} (${m.operation})`,
      meanMs: m.mean_ms ?? 0,
      opsPerSec: m.ops_per_sec ?? 0,
      heapKb: m.peak_memory_kb ?? 0,
    }));

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Benchmark Laboratory</h2>
          <p className="text-sm text-slate-400 mt-1">
            Reproducible empirical benchmarks. Research liboqs implementations are not FIPS-validated cryptographic modules.
          </p>
        </div>
        <select
          value={primitiveFilter}
          onChange={(e) => setPrimitiveFilter(e.target.value)}
          className="rounded bg-slate-900 border border-slate-700 px-3 py-1.5 text-xs text-slate-200"
        >
          <option value="all">All Primitive Types</option>
          <option value="kem_or_kex">KEM / Key Exchange</option>
          <option value="signature">Digital Signatures</option>
          <option value="symmetric_aead">Symmetric AEAD</option>
        </select>
      </header>

      {capabilities && !capabilities.available && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/20 p-4 text-xs text-amber-200">
          <strong>Native PQC Engine Notice:</strong> <code>liboqs</code> C shared library is not installed on this Windows host (
          {capabilities.error ?? "unavailable"}). Classical algorithms execute natively; PQC algorithms report{" "}
          <code>supported=false</code> honestly. Switch to Docker PQC (<code>:8001</code>) in the sidebar for live PQC runs.
        </div>
      )}

      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-4">
        <div className="flex flex-wrap gap-2">
          {ALL_ALGOS.map((algo) => {
            const on = selected.includes(algo);
            return (
              <button
                key={algo}
                type="button"
                onClick={() => toggleAlgo(algo)}
                className={`px-2.5 py-1 rounded text-xs font-medium border ${
                  on
                    ? "bg-cyan-500/20 border-cyan-500/50 text-cyan-300"
                    : "bg-slate-950 border-slate-700 text-slate-400"
                }`}
              >
                {algo}
              </button>
            );
          })}
        </div>
        <div className="flex flex-wrap items-center gap-4 text-xs">
          <label className="flex items-center gap-2 text-slate-300">
            Repetitions:
            <input
              type="number"
              min={3}
              max={100}
              value={repetitions}
              onChange={(e) => setRepetitions(Number(e.target.value))}
              className="w-20 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-100"
            />
          </label>
          <label className="flex items-center gap-2 text-slate-300">
            Warmup:
            <input
              type="number"
              min={0}
              max={20}
              value={warmup}
              onChange={(e) => setWarmup(Number(e.target.value))}
              className="w-16 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-100"
            />
          </label>
          <button
            type="button"
            disabled={running || selected.length === 0}
            onClick={handleRun}
            className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 font-medium text-white"
          >
            {running ? "Executing..." : "Run Measured Benchmark"}
          </button>
        </div>
        {error && <p className="text-xs text-rose-400">{error}</p>}
      </section>

      {chartData.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <h3 className="text-sm font-semibold text-white mb-3">Execution Latency (Mean ms)</h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 9 }} />
                  <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Bar dataKey="meanMs" name="Mean (ms)" fill="#22d3ee" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <h3 className="text-sm font-semibold text-white mb-3">Throughput (Ops/sec) &amp; Heap Peak (KiB)</h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 9 }} />
                  <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Legend />
                  <Bar dataKey="opsPerSec" name="Ops/sec" fill="#34d399" />
                  <Bar dataKey="heapKb" name="Python Heap Peak (KiB)" fill="#f59e0b" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      {activeRun && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">
              Run {activeRun.run_id.slice(0, 8)} ({activeRun.data_origin}) — {activeRun.repetitions} reps
            </h3>
            {runs.length > 1 && (
              <select
                value={activeRun.run_id}
                onChange={(e) => {
                  const found = runs.find((r) => r.run_id === e.target.value);
                  if (found) setActiveRun(found);
                }}
                className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-xs text-slate-200"
              >
                {runs.map((r) => (
                  <option key={r.run_id} value={r.run_id}>
                    {r.run_id.slice(0, 8)} ({r.measurements.length} ops)
                  </option>
                ))}
              </select>
            )}
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">Algorithm</th>
                  <th className="py-2 pr-3">Op</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Mean (ms)</th>
                  <th className="py-2 pr-3">Ops/sec</th>
                  <th className="py-2 pr-3">RSS (KB)</th>
                  <th className="py-2 pr-3">Verified</th>
                  <th className="py-2 pr-3">PubKey / Artifact (B)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {filteredMeasurements.map((m, i) => (
                  <tr key={`${m.algorithm}-${m.operation}-${i}`}>
                    <td className="py-2 pr-3 font-medium text-slate-200">{m.algorithm}</td>
                    <td className="py-2 pr-3 text-slate-300">{m.operation}</td>
                    <td className="py-2 pr-3">
                      {m.supported ? (
                        <span className="text-emerald-400">Measured</span>
                      ) : (
                        <span className="text-amber-400" title={m.limitation_reason ?? ""}>
                          Unsupported
                        </span>
                      )}
                    </td>
                    <td className="py-2 pr-3">{m.mean_ms !== null ? m.mean_ms.toFixed(4) : "—"}</td>
                    <td className="py-2 pr-3">{m.ops_per_sec ?? "—"}</td>
                    <td className="py-2 pr-3">{m.process_rss_kb ?? "—"}</td>
                    <td className="py-2 pr-3">{m.verified === null ? "—" : m.verified ? "Pass" : "Fail"}</td>
                    <td className="py-2 pr-3">
                      {m.public_key_bytes ?? "—"} / {m.signature_bytes ?? m.ciphertext_bytes ?? "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
