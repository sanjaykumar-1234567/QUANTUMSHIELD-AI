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

export function SignsentryPage() {
  const [caps, setCaps] = useState<Record<string, unknown> | null>(null);
  const [envelopes, setEnvelopes] = useState<Array<Record<string, unknown>>>([]);
  const [tlogStatus, setTlogStatus] = useState<Record<string, unknown> | null>(null);
  const [tlogHistory, setTlogHistory] = useState<Array<Record<string, unknown>>>([]);
  const [enterpriseCtx, setEnterpriseCtx] = useState<Record<string, unknown> | null>(null);

  const [filename, setFilename] = useState("release-manifest.json");
  const [contentText, setContentText] = useState('{"release":"quantumshield-5.8","status":"candidate"}');
  const [algorithm, setAlgorithm] = useState("ML-DSA-65");
  const [hashAlg, setHashAlg] = useState("SHA-256");

  const [signedResp, setSignedResp] = useState<Record<string, unknown> | null>(null);
  const [verifyText, setVerifyText] = useState('{"release":"quantumshield-5.8","status":"candidate"}');
  const [verifyEnvJson, setVerifyEnvJson] = useState("");
  const [verifyResp, setVerifyResp] = useState<Record<string, unknown> | null>(null);

  const [batchText, setBatchText] = useState("artifact-a.txt:alpha\nartifact-b.txt:beta\nartifact-c.txt:gamma");
  const [batchResp, setBatchResp] = useState<Record<string, unknown> | null>(null);

  const [merkleInput, setMerkleInput] = useState("leaf-0\nleaf-1\nleaf-2\nleaf-3");
  const [merkleTree, setMerkleTree] = useState<Record<string, unknown> | null>(null);
  const [merkleProofResp, setMerkleProofResp] = useState<Record<string, unknown> | null>(null);
  const [merkleVerifyResp, setMerkleVerifyResp] = useState<Record<string, unknown> | null>(null);

  const [trustResp, setTrustResp] = useState<Record<string, unknown> | null>(null);
  const [benchResp, setBenchResp] = useState<Record<string, unknown> | null>(null);
  const [recResp, setRecResp] = useState<Record<string, unknown> | null>(null);

  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [c, env, tv, th, ent] = await Promise.all([
        api.getSignsentryCapabilities(),
        api.getSignsentryEnvelopes(),
        api.verifySignsentryLog(),
        api.getSignsentryLogHistory(),
        api.getSignsentryEnterprise(),
      ]);
      setCaps(c);
      setEnvelopes(env.envelopes);
      setTlogStatus(tv);
      setTlogHistory(th.entries);
      setEnterpriseCtx(ent);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load SIGNSENTRY data");
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSign = async () => {
    setError(null);
    try {
      const res = await api.signSignsentryDetached({
        filename,
        content_text: contentText,
        algorithm,
        hash_algorithm: hashAlg,
      });
      setSignedResp(res);
      if (res.envelope) {
        setVerifyEnvJson(JSON.stringify(res.envelope, null, 2));
        setVerifyText(contentText);
      }
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Signing failed");
    }
  };

  const handleVerify = async () => {
    setError(null);
    try {
      const parsedEnv = JSON.parse(verifyEnvJson) as Record<string, unknown>;
      const res = await api.verifySignsentryDetached({
        content_text: verifyText,
        envelope: parsedEnv,
      });
      setVerifyResp(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verification failed (check envelope JSON)");
    }
  };

  const handleBatchSign = async () => {
    setError(null);
    try {
      const items = batchText
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line, i) => {
          const [fn, ...rest] = line.split(":");
          return { filename: fn || `item-${i}.txt`, content_text: rest.join(":") || line };
        });
      const res = await api.batchSignSignsentry({ items, algorithm, hash_algorithm: hashAlg });
      setBatchResp(res);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Batch sign failed");
    }
  };

  const handleBuildMerkle = async () => {
    setError(null);
    try {
      const items = merkleInput.split("\n").map((s) => s.trim()).filter(Boolean);
      const tree = await api.buildSignsentryMerkle(items, hashAlg);
      setMerkleTree(tree);
      if (items.length > 0) {
        const proof = await api.getSignsentryMerkleProof(String(tree.tree_id), 0);
        setMerkleProofResp(proof);
        const ver = await api.verifySignsentryMerkleProof({
          leaf_text: items[0],
          proof: proof.proof,
          expected_root_hex: tree.root_hex,
          hash_algorithm: hashAlg,
        });
        setMerkleVerifyResp(ver);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Merkle build/verify failed");
    }
  };

  const handleAppendLog = async () => {
    const env = (signedResp?.envelope as Record<string, unknown>) || (envelopes[0]?.envelope as Record<string, unknown>);
    if (!env) {
      setError("Sign an artifact first before appending to the transparency log.");
      return;
    }
    try {
      await api.appendSignsentryLog({
        artifact_digest: String(env.artifact_digest),
        envelope_digest: String(env.envelope_id),
        public_key_fingerprint: String(env.public_key_fingerprint),
        algorithm: String(env.signature_algorithm),
        merkle_root_ref: merkleTree ? String(merkleTree.root_hex) : null,
      });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Transparency log append failed");
    }
  };

  const handleTrustAssess = async () => {
    const env = (signedResp?.envelope as Record<string, unknown>) || (envelopes[0]?.envelope as Record<string, unknown>);
    if (!env) return;
    const res = await api.assessSignsentryCertTrust(String(env.public_key_fingerprint), true);
    setTrustResp(res);
  };

  const handleBenchmarkAndRecommend = async () => {
    setError(null);
    try {
      const b = await api.benchmarkSignsentry(algorithm, 20, 3);
      setBenchResp(b);
      const r = await api.recommendSignsentry();
      setRecResp(r);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Benchmark failed");
    }
  };

  const handleLinkAsset = async (assetId: string) => {
    const envId = String(envelopes[0]?.envelope_id || "");
    if (!envId) {
      setError("Sign at least one envelope before linking to an enterprise asset.");
      return;
    }
    const updated = await api.linkSignsentryEnterprise(assetId, envId, `Linked ${algorithm}`);
    setEnterpriseCtx(updated);
  };

  const algList = ((caps?.algorithms as Array<Record<string, unknown>>) || []);
  const benchChartData = useMemo(() => {
    const ops = ((benchResp?.operations as Array<Record<string, unknown>>) || []);
    return ops.map((o) => ({
      operation: String(o.operation),
      median_ms: Number(o.median_ms || 0),
      mean_ms: Number(o.mean_ms || 0),
    }));
  }, [benchResp]);

  return (
    <div className="space-y-6">
      {/* 1. Integrity Command Center */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-100">SIGNSENTRY: Digital Integrity Intelligence</h2>
          <p className="text-sm text-slate-400">
            Post-quantum ML-DSA/SLH-DSA & classical detached envelopes, Merkle proofs, append-only transparency log, and signer trust intelligence.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a href={api.getSignsentryExportUrl("json")} className="px-2.5 py-1.5 rounded bg-slate-800 border border-slate-700 text-xs text-slate-200">
            Export JSON
          </a>
          <a href={api.getSignsentryExportUrl("csv")} className="px-2.5 py-1.5 rounded bg-slate-800 border border-slate-700 text-xs text-slate-200">
            Export CSV
          </a>
          <a href={api.getSignsentryExportUrl("pdf")} className="px-2.5 py-1.5 rounded bg-cyan-600 text-xs font-medium text-white">
            Export PDF
          </a>
        </div>
      </div>

      {error && <div className="rounded border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
        <div className="rounded border border-slate-800 bg-slate-900/60 p-3">
          <p className="text-slate-400">liboqs Engine</p>
          <p className="text-lg font-bold text-cyan-300">{String(caps?.liboqs_version || "Classical Only")}</p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-900/60 p-3">
          <p className="text-slate-400">Persisted Envelopes</p>
          <p className="text-lg font-bold text-emerald-300">{envelopes.length}</p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-900/60 p-3">
          <p className="text-slate-400">Transparency Log</p>
          <p className="text-lg font-bold text-slate-100">
            {String(tlogStatus?.entry_count ?? 0)} ({tlogStatus?.chain_valid ? "Valid" : "Invalid"})
          </p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-900/60 p-3">
          <p className="text-slate-400">Key Policy</p>
          <p className="text-xs font-medium text-amber-300">Ephemeral keys only</p>
        </div>
      </div>

      {/* 2 & 3. Artifact Signing Studio & Detached Verification Center */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">2. Artifact Signing Studio</h3>
            <button type="button" onClick={() => void handleSign()} className="px-3 py-1 rounded bg-cyan-600 text-xs font-medium text-white">
              Sign Detached Envelope
            </button>
          </div>
          <div className="grid grid-cols-3 gap-2 text-xs">
            <input value={filename} onChange={(e) => setFilename(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200" />
            <select value={algorithm} onChange={(e) => setAlgorithm(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200">
              {algList.map((a) => (
                <option key={String(a.algorithm)} value={String(a.algorithm)}>
                  {String(a.algorithm)} {a.supported ? "" : "(Unavailable)"}
                </option>
              ))}
            </select>
            <select value={hashAlg} onChange={(e) => setHashAlg(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200">
              <option value="SHA-256">SHA-256</option>
              <option value="SHA3-256">SHA3-256</option>
            </select>
          </div>
          <textarea rows={3} value={contentText} onChange={(e) => setContentText(e.target.value)} className="w-full rounded bg-slate-950 border border-slate-700 p-2 text-xs font-mono text-slate-200" />
          {signedResp && (
            <div className="text-xs text-emerald-300 bg-slate-950/60 p-2 rounded border border-slate-800">
              Supported: {String(signedResp.supported)} | Verified: {String(signedResp.verified)} | Sign: {String(signedResp.sign_ms)} ms | Sig Size: {String(signedResp.signature_bytes)} B
            </div>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">3. Detached Signature Verification Center</h3>
            <button type="button" onClick={() => void handleVerify()} className="px-3 py-1 rounded bg-emerald-600 text-xs font-medium text-white">
              Verify Envelope
            </button>
          </div>
          <textarea rows={2} value={verifyText} onChange={(e) => setVerifyText(e.target.value)} placeholder="Original artifact text..." className="w-full rounded bg-slate-950 border border-slate-700 p-2 text-xs font-mono text-slate-200" />
          <textarea rows={3} value={verifyEnvJson} onChange={(e) => setVerifyEnvJson(e.target.value)} placeholder="Detached envelope JSON..." className="w-full rounded bg-slate-950 border border-slate-700 p-2 text-xs font-mono text-slate-200" />
          {verifyResp && (
            <div className={`text-xs p-2 rounded border ${verifyResp.valid ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" : "border-rose-500/40 bg-rose-500/10 text-rose-300"}`}>
              Valid: <strong>{String(verifyResp.valid)}</strong> — {String(verifyResp.reason)}
            </div>
          )}
        </section>
      </div>

      {/* 4 & 5. Batch Signing & Merkle Tree Research Lab */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">4. Batch Artifact Signing</h3>
            <button type="button" onClick={() => void handleBatchSign()} className="px-3 py-1 rounded bg-cyan-600 text-xs font-medium text-white">
              Batch Sign
            </button>
          </div>
          <textarea rows={3} value={batchText} onChange={(e) => setBatchText(e.target.value)} className="w-full rounded bg-slate-950 border border-slate-700 p-2 text-xs font-mono text-slate-200" />
          {batchResp && (
            <p className="text-xs text-slate-300">
              Total: <strong>{String(batchResp.total_artifacts)}</strong> | Valid: <strong className="text-emerald-300">{String(batchResp.valid_count)}</strong> | Failed: <strong>{String(batchResp.failed_count)}</strong> | Time: <strong>{String(batchResp.processing_ms)} ms</strong>
            </p>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">5. Merkle Tree Research Lab</h3>
            <button type="button" onClick={() => void handleBuildMerkle()} className="px-3 py-1 rounded bg-cyan-600 text-xs font-medium text-white">
              Build & Verify Proof
            </button>
          </div>
          <textarea rows={3} value={merkleInput} onChange={(e) => setMerkleInput(e.target.value)} className="w-full rounded bg-slate-950 border border-slate-700 p-2 text-xs font-mono text-slate-200" />
          {merkleTree && (
            <div className="text-xs space-y-1 text-slate-300">
              <p>Leaves: <strong>{String(merkleTree.leaf_count)}</strong> | Depth: <strong>{String(merkleTree.depth)}</strong> | Proof Verified: <strong className="text-emerald-300">{String(merkleVerifyResp?.valid)}</strong></p>
              <p className="font-mono text-[11px] truncate text-cyan-300">Root: {String(merkleTree.root_hex)}</p>
              <p className="text-[11px] text-slate-400">Proof Steps: {String(((merkleProofResp?.proof as unknown[]) || []).length)}</p>
            </div>
          )}
        </section>
      </div>

      {/* 6 & 7. Transparency Log & Certificate Trust */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">6. Transparency Log Explorer</h3>
            <button type="button" onClick={() => void handleAppendLog()} className="px-3 py-1 rounded bg-amber-600 text-xs font-medium text-white">
              Append Latest Envelope
            </button>
          </div>
          <p className="text-[11px] text-slate-400">{String(tlogStatus?.limitations || "")}</p>
          <div className="max-h-36 overflow-auto rounded border border-slate-800 divide-y divide-slate-800 text-xs">
            {tlogHistory.slice(0, 10).map((e) => (
              <div key={String(e.record_id)} className="p-2 flex justify-between font-mono text-[11px]">
                <span className="text-cyan-300">{String(e.algorithm)}</span>
                <span className="text-slate-400 truncate max-w-[200px]">{String(e.record_hash)}</span>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">7. Signer & Certificate Trust Assessment</h3>
            <button type="button" onClick={() => void handleTrustAssess()} className="px-3 py-1 rounded bg-slate-700 text-xs font-medium text-white">
              Assess Trust
            </button>
          </div>
          {trustResp ? (
            <div className="text-xs space-y-1 text-slate-300">
              <p>Signature Valid: <strong>{String(trustResp.signature_valid)}</strong> | Cert Match: <strong>{String(trustResp.public_key_matches_cert)}</strong> | Policy Trusted: <strong>{String(trustResp.signer_trusted_under_policy)}</strong></p>
              <p className="text-slate-400">{String(trustResp.reason)}</p>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Separates mathematical signature validity from X.509 certificate identity trust.</p>
          )}
        </section>
      </div>

      {/* 8, 9 & 10. Signature Benchmark, AI Recommender & Enterprise Integration */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">8 & 9. Signature Benchmark & AI Recommender</h3>
            <button type="button" onClick={() => void handleBenchmarkAndRecommend()} className="px-3 py-1 rounded bg-emerald-600 text-xs font-medium text-white">
              Benchmark & Recommend
            </button>
          </div>
          {benchChartData.length > 0 && (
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
          )}
          {recResp && (
            <p className="text-xs text-slate-300">
              Recommender: <strong>{String(recResp.status)}</strong> | Winner: <strong className="text-emerald-300">{String(recResp.recommended_algorithm || "Need >= 2 benchmarked algorithms")}</strong>
            </p>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">10 & 11. Enterprise Integrity & Envelope History</h3>
          <p className="text-xs text-slate-400">
            Signing Assets: <strong>{String(enterpriseCtx?.signing_assets_count ?? 0)}</strong> | Linked Envelopes: <strong>{String(enterpriseCtx?.links_count ?? 0)}</strong>
          </p>
          <div className="max-h-40 overflow-auto rounded border border-slate-800 divide-y divide-slate-800 text-xs">
            {((enterpriseCtx?.signing_assets as Array<Record<string, unknown>>) || []).slice(0, 12).map((a) => (
              <div key={String(a.asset_id)} className="p-2 flex items-center justify-between">
                <span className="truncate text-slate-200">{String(a.asset_name)} ({String(a.algorithm)})</span>
                <button type="button" onClick={() => void handleLinkAsset(String(a.asset_id))} className="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300 shrink-0">
                  Link Latest
                </button>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
