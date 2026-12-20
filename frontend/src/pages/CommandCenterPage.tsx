import { useEffect, useState } from "react";
import { api } from "../services/api";
import type { HealthResponse, PqcCapabilities, SummaryResponse } from "../types/api";

interface Props {
  health: HealthResponse | null;
  summary: SummaryResponse | null;
  capabilities: PqcCapabilities | null;
  error: string | null;
  onRefresh: () => void;
}

export function CommandCenterPage({ health, summary, capabilities, error, onRefresh }: Props) {
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [entCmd, setEntCmd] = useState<Record<string, unknown> | null>(null);
  const [riskReport, setRiskReport] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    void api.getEnterpriseCommandCenter().then(setEntCmd).catch(() => {});
  }, [summary]);

  const runAction = async (label: string, fn: () => Promise<void>) => {
    setBusyAction(label);
    setActionMsg(null);
    try {
      await fn();
      onRefresh();
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Operation failed");
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Command Center</h2>
          <p className="text-sm text-slate-400 mt-1">
            Live cryptographic posture, PQC library readiness, certificate health, migration status, and research telemetry.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="px-3 py-1.5 rounded border border-slate-700 hover:border-cyan-500 text-xs text-slate-200"
        >
          Refresh Telemetry
        </button>
      </header>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-4 text-sm text-rose-200">
          Backend connection error: {error}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-xs text-slate-400">API &amp; SQLite</div>
          <div className="text-xl font-semibold mt-1 text-emerald-400">
            {health ? `${health.status.toUpperCase()} (${health.database})` : "Connecting..."}
          </div>
          <div className="text-xs text-slate-500 mt-1">{health?.version ?? "—"}</div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-xs text-slate-400">PQC Engine (liboqs)</div>
          <div className={`text-xl font-semibold mt-1 ${capabilities?.available ? "text-emerald-400" : "text-amber-400"}`}>
            {capabilities?.available ? `Active (${capabilities.liboqs_version})` : "Unavailable (Fallback)"}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {capabilities?.available
              ? `${capabilities.ml_kem.length} KEM / ${capabilities.ml_dsa.length} DSA / ${capabilities.slh_dsa.length} SLH`
              : "Classical crypto active"}
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-xs text-slate-400">Discovered Crypto Assets</div>
          <div className="text-xl font-semibold mt-1 text-cyan-300">{summary?.assets_total ?? 0}</div>
          <div className="text-xs text-slate-500 mt-1">
            {summary?.classical_assets ?? 0} quantum-vulnerable classical refs
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-xs text-slate-400">Certificates Monitored</div>
          <div className="text-xl font-semibold mt-1 text-slate-100">{summary?.certificates_total ?? 0}</div>
          <div className="text-xs text-slate-500 mt-1">
            {summary?.certificates_expiring_or_expired ?? 0} expired or expiring (&le;30d)
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-xs text-slate-400">Supply-Chain Findings</div>
          <div className="text-xl font-semibold mt-1 text-amber-300">
            {summary?.vulnerabilities_osv ?? 0} OSV / {summary?.malicious_openssf ?? 0} MAL
          </div>
          <div className="text-xs text-slate-500 mt-1">OSV CVEs vs. OpenSSF Malicious</div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-xs text-slate-400">Benchmarks &amp; Protocol Runs</div>
          <div className="text-xl font-semibold mt-1 text-slate-100">
            {summary?.benchmark_runs ?? 0} / {summary?.protocol_experiments ?? 0}
          </div>
          <div className="text-xs text-slate-500 mt-1">Measured runs / Hybrid KEX runs</div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-xs text-slate-400">Migration &amp; Integrity</div>
          <div className="text-xl font-semibold mt-1 text-cyan-300">
            {summary?.migration_scenarios ?? 0} / {summary?.integrity_artifacts ?? 0}
          </div>
          <div className="text-xs text-slate-500 mt-1">Simulated scenarios / Signed artifacts</div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-xs text-slate-400">AI &amp; Side-Channel</div>
          <div className="text-xl font-semibold mt-1 text-cyan-300">
            {summary?.ai_experiments ?? 0} / {summary?.side_channel_datasets ?? 0}
          </div>
          <div className="text-xs text-slate-500 mt-1">XGBoost experiments / Trace datasets</div>
        </div>
      </div>

      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <h3 className="text-sm font-semibold text-white">Quick Intelligence Actions</h3>
        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() =>
              runAction("sample-integrity", async () => {
                const res = await api.runSampleIntegrityScan();
                setActionMsg(`Scanned ${res.manifest}: ${res.dependencies_scanned} dependencies checked via OSV & OpenSSF.`);
              })
            }
            className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white"
          >
            {busyAction === "sample-integrity" ? "Scanning..." : "Run Sample Supply-Chain Scan"}
          </button>
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() =>
              runAction("ct-sample", async () => {
                const res = await api.ingestCtSample();
                setActionMsg(`Ingested ${res.records.length} controlled CT sample records.`);
              })
            }
            className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-xs font-medium text-slate-200 border border-slate-700"
          >
            {busyAction === "ct-sample" ? "Ingesting..." : "Load Controlled CT Sample"}
          </button>
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() =>
              runAction("graph", async () => {
                const g = await api.buildGraph();
                setActionMsg(`Rebuilt trust graph: ${g.metrics.node_count} nodes, ${g.metrics.edge_count} edges.`);
              })
            }
            className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-xs font-medium text-slate-200 border border-slate-700"
          >
            {busyAction === "graph" ? "Building..." : "Rebuild Trust Graph"}
          </button>
        </div>
        {actionMsg && <p className="text-xs text-cyan-300">{actionMsg}</p>}
      </section>

      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-cyan-300">Unified Enterprise &amp; Cross-Module Risk Intelligence</h3>
            <p className="text-xs text-slate-400">
              Evidence Status: <strong>{String(entCmd?.evidence_status || "checking")}</strong> | Policy Compliance:{" "}
              <strong>
                {(entCmd?.policy_compliance as Record<string, unknown>)?.compliance_ratio != null
                  ? `${String((entCmd?.policy_compliance as Record<string, unknown>).compliance_ratio)}%`
                  : "Not Evaluated"}
              </strong>{" "}
              | Readiness:{" "}
              <strong>
                {(entCmd?.migration_readiness as Record<string, unknown>)?.readiness_score != null
                  ? String((entCmd?.migration_readiness as Record<string, unknown>).readiness_score)
                  : "Insufficient Data"}
              </strong>
            </p>
          </div>
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() =>
              runAction("risk-correlate", async () => {
                const res = await api.correlateEnterpriseRisks();
                setRiskReport(res);
              })
            }
            className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white"
          >
            {busyAction === "risk-correlate" ? "Correlating..." : "Correlate Cross-Module Risks"}
          </button>
        </div>
        {riskReport && (
          <div className="space-y-2 text-xs">
            <p className="text-slate-300">
              Correlated Findings: <strong className="text-amber-300">{String(riskReport.total_findings)}</strong> —{" "}
              <span className="text-slate-400">{String(riskReport.disclaimer)}</span>
            </p>
            <div className="max-h-40 overflow-auto rounded border border-slate-800 divide-y divide-slate-800">
              {((riskReport.findings as Array<Record<string, unknown>>) || []).slice(0, 12).map((f) => (
                <div key={String(f.finding_id)} className="p-2 text-[11px]">
                  <span className="font-semibold text-amber-300">[{String(f.severity)}]</span>{" "}
                  <span className="text-cyan-300">{String(f.affected_asset)}</span> — {String(f.reasoning)}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
