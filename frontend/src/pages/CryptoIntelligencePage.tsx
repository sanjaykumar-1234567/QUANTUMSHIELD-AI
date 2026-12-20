import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { CryptoStandard } from "../types/api";

export function CryptoIntelligencePage({ standards }: { standards: CryptoStandard[] }) {
  const [filter, setFilter] = useState<string>("all");

  const filtered = useMemo(() => {
    if (filter === "all") return standards;
    return standards.filter((s) => s.primitive_type === filter || s.quantum_status === filter);
  }, [standards, filter]);

  const chartData = useMemo(
    () =>
      filtered
        .filter((s) => s.public_key_bytes !== null)
        .map((s) => ({
          algorithm: s.algorithm,
          publicKey: s.public_key_bytes ?? 0,
          artifact: s.signature_bytes ?? s.ciphertext_bytes ?? 0,
        })),
    [filtered]
  );

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Crypto Intelligence</h2>
          <p className="text-sm text-slate-400 mt-1">
            Authoritative NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), and classical baselines.
          </p>
        </div>
        <select
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          className="rounded bg-slate-900 border border-slate-700 px-3 py-1.5 text-xs text-slate-200"
        >
          <option value="all">All Primitives</option>
          <option value="kem_or_kex">KEM / Key Exchange</option>
          <option value="signature">Digital Signatures</option>
          <option value="symmetric_aead">Symmetric AEAD</option>
          <option value="quantum_safe">Quantum-Safe Only</option>
          <option value="vulnerable">Quantum-Vulnerable</option>
        </select>
      </header>

      <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
        <h3 className="text-sm font-semibold text-white mb-3">Public Key vs. Signature / Ciphertext Size (Bytes)</h3>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="algorithm" tick={{ fill: "#94a3b8", fontSize: 10 }} />
              <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
              <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
              <Legend />
              <Bar dataKey="publicKey" name="Public Key (B)" fill="#22d3ee" />
              <Bar dataKey="artifact" name="Signature / Ciphertext (B)" fill="#f59e0b" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 pr-4">Algorithm</th>
              <th className="py-2 pr-4">Primitive</th>
              <th className="py-2 pr-4">Standard</th>
              <th className="py-2 pr-4">Quantum Status</th>
              <th className="py-2 pr-4">PubKey (B)</th>
              <th className="py-2 pr-4">Sig/CT (B)</th>
              <th className="py-2 pr-4">Recommended Migration Target</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {filtered.map((s) => (
              <tr key={s.algorithm}>
                <td className="py-2 pr-4 font-medium text-slate-200">{s.algorithm}</td>
                <td className="py-2 pr-4 text-slate-400">{s.primitive_type}</td>
                <td className="py-2 pr-4 text-slate-400">{s.standard_ref}</td>
                <td className="py-2 pr-4">
                  <span
                    className={
                      s.quantum_status === "quantum_safe"
                        ? "text-emerald-400"
                        : s.quantum_status === "grover_reduced"
                          ? "text-amber-300"
                          : "text-rose-400"
                    }
                  >
                    {s.quantum_status}
                  </span>
                </td>
                <td className="py-2 pr-4">{s.public_key_bytes ?? "—"}</td>
                <td className="py-2 pr-4">{s.signature_bytes ?? s.ciphertext_bytes ?? "—"}</td>
                <td className="py-2 pr-4 text-slate-300">{s.recommended_replacement}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
