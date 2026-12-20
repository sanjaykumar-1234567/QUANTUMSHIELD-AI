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

export function ResearchHubPage() {
  const [overview, setOverview] = useState<Record<string, unknown> | null>(null);
  const [projects, setProjects] = useState<Array<Record<string, unknown>>>([]);
  const [experiments, setExperiments] = useState<Array<Record<string, unknown>>>([]);
  const [datasets, setDatasets] = useState<Record<string, unknown> | null>(null);
  const [models, setModels] = useState<Array<Record<string, unknown>>>([]);
  const [workflows, setWorkflows] = useState<Record<string, unknown> | null>(null);

  const [moduleFilter, setModuleFilter] = useState("");
  const [projTitle, setProjTitle] = useState("");
  const [projObj, setProjObj] = useState("");
  const [projDomain, setProjDomain] = useState("post_quantum_cryptography");
  const [selectedProjId, setSelectedProjId] = useState("");
  const [selectedExpIds, setSelectedExpIds] = useState<string[]>([]);

  const [reproRes, setReproRes] = useState<Record<string, unknown> | null>(null);
  const [compareRes, setCompareRes] = useState<Record<string, unknown> | null>(null);
  const [evidenceRes, setEvidenceRes] = useState<Record<string, unknown> | null>(null);
  const [workflowRes, setWorkflowRes] = useState<Record<string, unknown> | null>(null);
  const [reportRes, setReportRes] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [ov, pr, ex, ds, mo, wf] = await Promise.all([
        api.getResearchOverview(),
        api.getResearchProjects(),
        api.getUnifiedExperiments(moduleFilter || undefined),
        api.getUnifiedDatasets(),
        api.getUnifiedModels(),
        api.getResearchWorkflows(),
      ]);
      setOverview(ov);
      setProjects(pr.projects);
      if (!selectedProjId && pr.projects.length > 0) {
        setSelectedProjId(String(pr.projects[0].project_id));
      }
      setExperiments(ex.experiments);
      setDatasets(ds);
      setModels(mo.models);
      setWorkflows(wf);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load Research Hub");
    }
  }, [moduleFilter, selectedProjId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleCreateProject = async () => {
    if (!projTitle.trim() || !projObj.trim()) return;
    setError(null);
    try {
      const created = await api.createResearchProject({
        title: projTitle.trim(),
        objective: projObj.trim(),
        domain: projDomain,
      });
      setProjTitle("");
      setProjObj("");
      setSelectedProjId(String(created.project_id));
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Project creation failed");
    }
  };

  const toggleExpSelect = (id: string) => {
    setSelectedExpIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleCompare = async () => {
    if (selectedExpIds.length < 2) {
      setError("Select at least 2 experiments to compare.");
      return;
    }
    setError(null);
    const res = await api.compareResearchExperiments(selectedExpIds);
    setCompareRes(res);
  };

  const handleReproduce = async (eid: string) => {
    setError(null);
    const res = await api.reproduceExperiment(eid);
    setReproRes(res);
    await loadAll();
  };

  const handleEvidence = async (eid: string) => {
    setError(null);
    const res = await api.assessResearchEvidence(eid);
    setEvidenceRes(res);
  };

  const handleRunWorkflow = async (wfType: string) => {
    setError(null);
    const res = await api.executeResearchWorkflow(wfType, selectedProjId || undefined);
    setWorkflowRes(res);
    await loadAll();
  };

  const handleGenerateReport = async () => {
    if (!selectedProjId) return;
    setError(null);
    const res = await api.generateResearchReport(selectedProjId);
    setReportRes(res);
  };

  const analytics = (overview?.analytics as Record<string, unknown>) || {};
  const byModule = ((analytics.experiments_by_module as Array<Record<string, unknown>>) || []);
  const catalogStatus = ((datasets?.public_catalog_readiness as Array<Record<string, unknown>>) || []);

  return (
    <div className="space-y-6">
      {/* 1. Command Center */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-100">RESEARCH HUB: Unified Research & Reproducibility</h2>
          <p className="text-sm text-slate-400">
            Cross-module experiment registry, dataset provenance, reproducibility verification, workflow orchestration, and scientific reporting.
          </p>
        </div>
        <div className="flex gap-2">
          <a href={api.getResearchExportUrl("csv")} className="px-2.5 py-1.5 rounded bg-slate-800 border border-slate-700 text-xs text-slate-200">
            Export CSV
          </a>
          <a href={api.getResearchExportUrl("pdf")} className="px-2.5 py-1.5 rounded bg-cyan-600 text-xs font-medium text-white">
            Export PDF
          </a>
        </div>
      </div>

      {error && <div className="rounded border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
        <div className="rounded border border-slate-800 bg-slate-900/60 p-3">
          <p className="text-slate-400">Research Projects</p>
          <p className="text-xl font-bold text-cyan-300">{String(analytics.total_projects ?? 0)}</p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-900/60 p-3">
          <p className="text-slate-400">Unified Experiments</p>
          <p className="text-xl font-bold text-emerald-300">{String(analytics.total_experiments ?? 0)}</p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-900/60 p-3">
          <p className="text-slate-400">Registered Models</p>
          <p className="text-xl font-bold text-slate-100">{String(analytics.total_models ?? 0)}</p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-900/60 p-3">
          <p className="text-slate-400">Executed Workflows</p>
          <p className="text-xl font-bold text-amber-300">{String(analytics.total_workflows ?? 0)}</p>
        </div>
      </div>

      {/* 2 & 11. Research Project Manager & Analytics */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">2. Research Project Manager</h3>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <input value={projTitle} onChange={(e) => setProjTitle(e.target.value)} placeholder="Project Title" className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200" />
            <select value={projDomain} onChange={(e) => setProjDomain(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200">
              <option value="post_quantum_cryptography">Post-Quantum Cryptography</option>
              <option value="hybrid_protocol_intelligence">Hybrid Protocol Intelligence</option>
              <option value="digital_integrity">Digital Integrity</option>
              <option value="side_channel_leakage">Side-Channel Leakage</option>
              <option value="cross_domain">Cross-Domain</option>
            </select>
          </div>
          <div className="flex gap-2 text-xs">
            <input value={projObj} onChange={(e) => setProjObj(e.target.value)} placeholder="Research Objective" className="flex-1 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200" />
            <button type="button" onClick={() => void handleCreateProject()} className="px-3 py-1 rounded bg-cyan-600 text-white font-medium">
              Create Project
            </button>
          </div>
          <div className="flex gap-2 text-xs">
            <select value={selectedProjId} onChange={(e) => setSelectedProjId(e.target.value)} className="flex-1 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200">
              <option value="">Select Active Project...</option>
              {projects.map((p) => (
                <option key={String(p.project_id)} value={String(p.project_id)}>
                  {String(p.title)} ({String(p.experiment_count)} exps)
                </option>
              ))}
            </select>
            <button type="button" onClick={() => void handleGenerateReport()} disabled={!selectedProjId} className="px-3 py-1 rounded bg-emerald-600 disabled:opacity-40 text-white font-medium">
              Generate Report
            </button>
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">11. Cross-Domain Experiments by Module</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={byModule}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="module" stroke="#94a3b8" fontSize={10} />
                <YAxis stroke="#94a3b8" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Bar dataKey="count" fill="#22d3ee" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>

      {/* 3, 5, 6, 7 & 9. Unified Experiment Explorer, Reproducibility, Comparison & Evidence */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-cyan-300">3, 6, 7 & 9. Unified Experiment Explorer, Reproducibility & Comparison</h3>
          <div className="flex gap-2 text-xs">
            <select value={moduleFilter} onChange={(e) => setModuleFilter(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200">
              <option value="">All Modules</option>
              <option value="benchmark">benchmark</option>
              <option value="ai">ai</option>
              <option value="decision">decision</option>
              <option value="protoguard">protoguard</option>
              <option value="signsentry">signsentry</option>
              <option value="leaklab">leaklab</option>
              <option value="migration">migration</option>
            </select>
            <button type="button" onClick={() => void handleCompare()} className="px-3 py-1 rounded bg-amber-600 text-white font-medium">
              Compare Selected ({selectedExpIds.length})
            </button>
          </div>
        </div>
        <div className="max-h-56 overflow-auto rounded border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400 sticky top-0">
              <tr>
                <th className="p-2">Sel</th>
                <th className="p-2">Module</th>
                <th className="p-2">Type</th>
                <th className="p-2">Algorithm</th>
                <th className="p-2">Provenance</th>
                <th className="p-2">Repro Status</th>
                <th className="p-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {experiments.slice(0, 40).map((e) => {
                const eid = String(e.experiment_id);
                return (
                  <tr key={eid} className="hover:bg-slate-800/40">
                    <td className="p-2">
                      <input type="checkbox" checked={selectedExpIds.includes(eid)} onChange={() => toggleExpSelect(eid)} />
                    </td>
                    <td className="p-2 text-cyan-300">{String(e.module)}</td>
                    <td className="p-2 text-slate-200">{String(e.experiment_type)}</td>
                    <td className="p-2 text-slate-300">{String(e.algorithm)}</td>
                    <td className="p-2 text-slate-400">{String(e.provenance)}</td>
                    <td className="p-2 text-emerald-300">{String(e.reproducibility_status)}</td>
                    <td className="p-2 flex gap-1">
                      <button type="button" onClick={() => void handleReproduce(eid)} className="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300">
                        Rerun
                      </button>
                      <button type="button" onClick={() => void handleEvidence(eid)} className="px-2 py-0.5 rounded bg-slate-700 text-slate-200">
                        Evidence
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {(reproRes || compareRes || evidenceRes) && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[11px]">
            {reproRes && <pre className="bg-slate-950 p-2 rounded border border-slate-800 overflow-auto">{JSON.stringify(reproRes, null, 2)}</pre>}
            {compareRes && <pre className="bg-slate-950 p-2 rounded border border-slate-800 overflow-auto">{JSON.stringify({ compatible: compareRes.compatible, reasons: compareRes.incompatibility_reasons }, null, 2)}</pre>}
            {evidenceRes && <pre className="bg-slate-950 p-2 rounded border border-slate-800 overflow-auto">{JSON.stringify(evidenceRes, null, 2)}</pre>}
          </div>
        )}
      </section>

      {/* 4 & 8. Dataset Provenance & Research Workflows */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">4. Dataset Provenance & Readiness</h3>
          <div className="space-y-2 text-xs">
            {catalogStatus.map((c) => (
              <div key={String(c.dataset_key)} className="p-2 rounded border border-slate-800 bg-slate-950/60 flex justify-between">
                <span>{String(c.name)} ({String(c.approx_size_mb)} MB)</span>
                <span className={c.acquired ? "text-emerald-300" : "text-amber-300"}>{String(c.acquisition_status)}</span>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">8. Research Workflow Orchestration</h3>
          <div className="flex flex-wrap gap-2 text-xs">
            {Object.entries((workflows?.templates as Record<string, string>) || {}).map(([key]) => (
              <button
                key={key}
                type="button"
                onClick={() => void handleRunWorkflow(key)}
                className="px-2.5 py-1.5 rounded bg-cyan-600 text-white font-medium hover:bg-cyan-500"
              >
                Run {key}
              </button>
            ))}
          </div>
          {workflowRes && (
            <pre className="text-[11px] bg-slate-950 p-2 rounded border border-slate-800 overflow-auto text-emerald-300">
              {JSON.stringify(workflowRes, null, 2)}
            </pre>
          )}
        </section>
      </div>

      {/* 10 & 12. Unified Models & Report Preview */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-cyan-300">10. Unified AI Model Registry ({models.length})</h3>
          <div className="max-h-40 overflow-auto rounded border border-slate-800 divide-y divide-slate-800 text-xs">
            {models.slice(0, 15).map((m) => (
              <div key={String(m.model_id)} className="p-2 flex justify-between">
                <span className="font-mono text-slate-200">{String(m.model_id)} ({String(m.model_family)})</span>
                <span className={m.checksum_verified ? "text-emerald-300" : "text-rose-300"}>
                  SHA-256: {m.checksum_verified ? "OK" : "Mismatch"}
                </span>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-cyan-300">12. Consolidated Project Report</h3>
          {reportRes ? (
            <pre className="text-[11px] bg-slate-950 p-2 rounded border border-slate-800 max-h-40 overflow-auto text-slate-300">
              {JSON.stringify(reportRes, null, 2)}
            </pre>
          ) : (
            <p className="text-xs text-slate-500">Select or create a Research Project above and click Generate Report.</p>
          )}
        </section>
      </div>
    </div>
  );
}
