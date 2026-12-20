import { useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../services/api";

export function ProtocolLabPage() {
  const [rttMs, setRttMs] = useState(25);
  const [comparisons, setComparisons] = useState<Array<Record<string, unknown>>>([]);
  const [selectedMode, setSelectedMode] = useState("hybrid_x25519_mlkem768");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleCompare = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.compareProtocolModes(rttMs);
      setComparisons(res.comparisons);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Protocol comparison failed");
    } finally {
      setBusy(false);
    }
  };

  const active = comparisons.find((c) => c.mode === selectedMode) ?? comparisons[0];
  const chartData = comparisons
    .filter((c) => c.supported)
    .map((c) => ({
      mode: String(c.mode),
      pubKey: Number(c.public_key_bytes ?? 0),
      ciphertext: Number(c.ciphertext_bytes ?? 0),
      totalHandshake: Number(c.handshake_total_bytes ?? 0),
    }));

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Protocol &amp; Hybrid Handshake Lab</h2>
          <p className="text-sm text-slate-400 mt-1">
            Classical X25519 vs. ML-KEM-768 vs. Hybrid HKDF-SHA256 composition and simulated TLS 1.3 MTU overhead.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label className="text-xs text-slate-300 flex items-center gap-2">
            Simulated RTT (ms):
            <input
              type="number"
              min={0}
              max={500}
              value={rttMs}
              onChange={(e) => setRttMs(Number(e.target.value))}
              className="w-20 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-100"
            />
          </label>
          <button
            type="button"
            disabled={busy}
            onClick={handleCompare}
            className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white"
          >
            {busy ? "Running..." : "Compare All 3 Modes"}
          </button>
        </div>
      </header>

      <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200">
        <strong>Protocol Boundary Notice:</strong> Actual X25519, ML-KEM-768, and HKDF-SHA256 operations are executed,
        but local hybrid composition is <strong>not</strong> a wire-level standards-compliant TLS 1.3 handshake.
      </div>

      {error && <div className="text-xs text-rose-400">{error}</div>}

      {chartData.length > 0 && (
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="text-sm font-semibold text-white mb-3">Handshake Payload Size Comparison (Bytes)</h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="mode" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Legend />
                <Bar dataKey="pubKey" name="Public Key / Share (B)" fill="#22d3ee" />
                <Bar dataKey="ciphertext" name="Ciphertext / Peer Share (B)" fill="#f59e0b" />
                <Bar dataKey="totalHandshake" name="Est. Total Handshake (B)" fill="#818cf8" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {comparisons.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {comparisons.map((c) => (
            <button
              key={String(c.mode)}
              type="button"
              onClick={() => setSelectedMode(String(c.mode))}
              className={`text-left rounded-lg border p-4 space-y-2 ${
                active?.mode === c.mode
                  ? "border-cyan-500/60 bg-cyan-950/20"
                  : "border-slate-800 bg-slate-900/60"
              }`}
            >
              <div className="text-sm font-semibold text-white">{String(c.mode)}</div>
              {c.supported ? (
                <div className="text-xs text-slate-300 space-y-1">
                  <div>Secret Match: <span className="text-emerald-400">{String(c.shared_secret_verified)}</span></div>
                  <div>Tamper Rejected: <span className="text-emerald-400">{String(c.tamper_rejected)}</span></div>
                  <div>Crypto Latency: {String(c.crypto_latency_ms)} ms</div>
                  <div>Simulated Total: {String(c.simulated_total_ms)} ms ({String(c.tcp_segments_estimated)} TCP segs)</div>
                </div>
              ) : (
                <div className="text-xs text-amber-400">{String(c.limitation_reason)}</div>
              )}
            </button>
          ))}
        </div>
      )}

      {active && Array.isArray(active.stages) && active.stages.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-white">Interactive Handshake Stage Flow ({String(active.mode)})</h3>
          <div className="space-y-2">
            {(active.stages as Array<Record<string, unknown>>).map((st, idx) => (
              <div
                key={idx}
                className="flex flex-wrap items-center justify-between rounded border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
              >
                <span className="font-medium text-slate-200">{String(st.stage)}</span>
                <div className="flex items-center gap-3">
                  <span className="text-slate-400">{String(st.output_bytes)} B</span>
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300">{String(st.origin)}</span>
                  <span className="text-emerald-400">{String(st.status)}</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
