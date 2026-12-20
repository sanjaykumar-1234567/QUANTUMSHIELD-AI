import { useEffect, useState } from "react";
import { api } from "../services/api";

const SIG_ALGOS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "ECDSA-P256", "RSA-2048"];

export function IntegrityLabPage() {
  const [filename, setFilename] = useState("release-manifest.json");
  const [contentText, setContentText] = useState('{"artifact":"quantumshield-core","version":"0.3.0"}');
  const [algorithm, setAlgorithm] = useState("ML-DSA-65");
  const [signResult, setSignResult] = useState<Record<string, unknown> | null>(null);
  const [artifacts, setArtifacts] = useState<Array<Record<string, unknown>>>([]);
  const [findings, setFindings] = useState<Array<Record<string, unknown>>>([]);
  const [busy, setBusy] = useState(false);

  const loadHistory = () => {
    api.getSignedArtifacts().then((r) => setArtifacts(r.artifacts)).catch(() => {});
    api.getIntegrityFindings().then((r) => setFindings(r.findings)).catch(() => {});
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleFileUpload = async (file: File | undefined) => {
    if (!file) return;
    setFilename(file.name);
    setContentText(await file.text());
  };

  const handleSign = async () => {
    setBusy(true);
    try {
      const res = await api.signArtifact(filename, contentText, algorithm, true);
      setSignResult(res);
      loadHistory();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-semibold text-white">Quantum-Safe Integrity Lab</h2>
        <p className="text-sm text-slate-400 mt-1">
          Artifact fingerprinting (SHA-256 &amp; SHA3-256), Merkle tree proofs, PQC/classical signing, and tamper rejection.
        </p>
      </header>

      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <input
            type="file"
            onChange={(e) => handleFileUpload(e.target.files?.[0])}
            className="text-slate-300"
          />
          <input
            type="text"
            value={filename}
            onChange={(e) => setFilename(e.target.value)}
            className="rounded bg-slate-950 border border-slate-700 px-2.5 py-1 text-slate-100"
          />
          <select
            value={algorithm}
            onChange={(e) => setAlgorithm(e.target.value)}
            className="rounded bg-slate-950 border border-slate-700 px-2.5 py-1 text-slate-100"
          >
            {SIG_ALGOS.map((a) => (
              <option key={a} value={a}>{a}</option>
            ))}
          </select>
          <button
            type="button"
            disabled={busy}
            onClick={handleSign}
            className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 font-medium text-white"
          >
            {busy ? "Signing..." : "Hash, Sign, Verify & Tamper-Test"}
          </button>
        </div>

        <textarea
          rows={4}
          value={contentText}
          onChange={(e) => setContentText(e.target.value)}
          className="w-full rounded bg-slate-950 border border-slate-700 p-2.5 text-xs font-mono text-slate-200"
        />
      </section>

      {signResult && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 text-xs space-y-2">
          <h3 className="text-sm font-semibold text-white">Signature &amp; Merkle Verification Result</h3>
          {signResult.supported ? (
            <div className="space-y-1 text-slate-300">
              <div>
                Algorithm: <span className="text-cyan-300">{String(signResult.signature_algorithm)}</span> |{" "}
                Sign: <span className="text-slate-200">{String(signResult.sign_ms)} ms</span> |{" "}
                Verify: <span className="text-slate-200">{String(signResult.verify_ms)} ms</span> |{" "}
                Sig Size: <span className="text-slate-200">{String(signResult.signature_bytes)} B</span>
              </div>
              <div>
                Signature Verified: <span className="text-emerald-400">{String(signResult.verified)}</span> |{" "}
                Modified-Msg Rejected: <span className="text-emerald-400">{String(signResult.modified_message_rejected)}</span> |{" "}
                Modified-Sig Rejected: <span className="text-emerald-400">{String(signResult.modified_signature_rejected)}</span>
              </div>
              <div className="font-mono break-all text-[11px]">SHA-256: {String(signResult.sha256_hex)}</div>
              <div className="font-mono break-all text-[11px]">SHA3-256: {String(signResult.sha3_256_hex)}</div>
              <div className="font-mono break-all text-[11px]">
                Merkle Root: {String((signResult.merkle as Record<string, unknown>)?.merkle_root_hex)} (Proof verified:{" "}
                {String((signResult.merkle as Record<string, unknown>)?.proof_verified)})
              </div>
              <div className="text-amber-300 pt-1">{String(signResult.key_management_notice)}</div>
            </div>
          ) : (
            <div className="text-amber-400">{String(signResult.limitation_reason)}</div>
          )}
        </section>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="text-sm font-semibold text-white mb-2">Signed Artifacts History ({artifacts.length})</h3>
          <ul className="space-y-1 text-xs text-slate-300">
            {artifacts.slice(0, 6).map((a) => (
              <li key={String(a.artifact_id)} className="flex justify-between border-b border-slate-800/60 py-1">
                <span>{String(a.filename)} ({String(a.signature_algorithm)})</span>
                <span className="text-emerald-400">{a.verified ? "Verified" : "Failed"}</span>
              </li>
            ))}
          </ul>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="text-sm font-semibold text-white mb-2">Supply-Chain Findings (OSV &amp; OpenSSF: {findings.length})</h3>
          <ul className="space-y-1 text-xs text-slate-300">
            {findings.slice(0, 6).map((f) => (
              <li key={String(f.finding_id)} className="flex justify-between border-b border-slate-800/60 py-1">
                <span>{String(f.package_name)} — {String(f.vuln_id)}</span>
                <span className={f.source === "openssf_malicious" ? "text-rose-400" : "text-amber-300"}>
                  {String(f.source)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
