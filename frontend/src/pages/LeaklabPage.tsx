import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../services/api";

export function LeaklabPage() {
  const [catalog, setCatalog] = useState<Array<Record<string, unknown>>>([]);
  const [datasets, setDatasets] = useState<Array<Record<string, unknown>>>([]);
  const [experiments, setExperiments] = useState<Array<Record<string, unknown>>>([]);
  const [models, setModels] = useState<Array<Record<string, unknown>>>([]);

  const [filePath, setFilePath] = useState("./data/raw/ascad/ASCAD.h5");
  const [selectedDatasetId, setSelectedDatasetId] = useState("");
  const [statMethod, setStatMethod] = useState<"tvla" | "snr" | "nicv">("tvla");
  const [modelFamily, setModelFamily] = useState("1d_cnn");

  const [acqResult, setAcqResult] = useState<Record<string, unknown> | null>(null);
  const [preview, setPreview] = useState<Record<string, unknown> | null>(null);
  const [statResult, setStatResult] = useState<Record<string, unknown> | null>(null);
  const [trainResult, setTrainResult] = useState<Record<string, unknown> | null>(null);
  const [assessment, setAssessment] = useState<Record<string, unknown> | null>(null);
  const [aesHdAudit, setAesHdAudit] = useState<Record<string, unknown> | null>(null);

  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [cat, dsRes, expRes, modRes, auditRes] = await Promise.all([
        api.getLeaklabCatalog(),
        api.getSideChannelDatasets(),
        api.compareLeaklabExperiments(),
        api.getLeaklabModels(),
        api.getAesHdScientificAudit().catch(() => null),
      ]);
      setCatalog(cat.catalog);
      const reg = (dsRes.registered_datasets as Array<Record<string, unknown>>) || [];
      setDatasets(reg);
      if (!selectedDatasetId && reg.length > 0) {
        setSelectedDatasetId(String(reg[0].dataset_id));
      }
      setExperiments(expRes.experiments);
      setModels(modRes.models);
      if (auditRes && auditRes.available) {
        setAesHdAudit(auditRes);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load LEAKLAB AI data");
    }
  }, [selectedDatasetId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleAcquireCheck = async (datasetKey: string, confirmDownload = false) => {
    setError(null);
    try {
      const res = await api.acquireLeaklabDataset({ dataset_key: datasetKey, confirm_download: confirmDownload });
      setAcqResult(res);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Acquisition check failed");
    }
  };

  const handleRegister = async () => {
    setError(null);
    try {
      const res = await api.registerLeaklabDataset({ file_path: filePath });
      setSelectedDatasetId(String(res.dataset_id));
      const prev = await api.previewLeaklabDataset(String(res.dataset_id));
      setPreview(prev);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Dataset registration failed");
    }
  };

  const handleRunStat = async () => {
    if (!selectedDatasetId) return;
    setError(null);
    try {
      const res = await api.runLeaklabAnalysis(statMethod, { dataset_id: selectedDatasetId });
      setStatResult(res);
      const prev = await api.previewLeaklabDataset(selectedDatasetId);
      setPreview(prev);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Statistical analysis failed");
    }
  };

  const handleTrain = async () => {
    if (!selectedDatasetId) return;
    setError(null);
    try {
      const res = await api.trainLeaklabModel({
        dataset_id: selectedDatasetId,
        model_family: modelFamily,
        epochs: 15,
      });
      setTrainResult(res);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Model training failed");
    }
  };

  const handleAssess = async () => {
    if (!selectedDatasetId) return;
    setError(null);
    try {
      const res = await api.createLeaklabAssessment(selectedDatasetId);
      setAssessment(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Assessment failed");
    }
  };

  const traceChartData = useMemo(() => {
    const raw = (preview?.mean_trace_preview as number[]) || [];
    return raw.map((v, idx) => ({ sample: idx, amplitude: v }));
  }, [preview]);

  const statChartData = useMemo(() => {
    const summary = (statResult?.summary as Record<string, unknown>) || {};
    const vals = (summary.score_preview as number[]) || [];
    return vals.map((v, idx) => ({ sample: idx, score: v }));
  }, [statResult]);

  const attrChartData = useMemo(() => {
    const vals = (trainResult?.attribution_preview as number[]) || [];
    return vals.map((v, idx) => ({ sample: idx, attribution: v }));
  }, [trainResult]);

  const modelCompareData = useMemo(
    () =>
      experiments
        .filter((e) => (e.metrics as Record<string, unknown>)?.accuracy !== undefined)
        .slice(0, 8)
        .map((e) => ({
          method: String(e.method),
          accuracy: Number(((e.metrics as Record<string, unknown>).accuracy as number) || 0),
          f1: Number(((e.metrics as Record<string, unknown>).f1_macro as number) || 0),
        })),
    [experiments],
  );

  return (
    <div className="space-y-6">
      {/* 1. Command Center */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-100">LEAKLAB AI: Side-Channel Leakage & DL Intelligence</h2>
          <p className="text-sm text-slate-400">
            Defensive side-channel research: public dataset readiness, TVLA/SNR/NICV leakage statistics, leak-free ML/DL training, and sample attribution.
          </p>
        </div>
        <div className="flex gap-2">
          <a href={api.getLeaklabReportUrl("json")} className="px-2.5 py-1.5 rounded bg-slate-800 border border-slate-700 text-xs text-slate-200">
            Export JSON
          </a>
          <a href={api.getLeaklabReportUrl("pdf")} className="px-2.5 py-1.5 rounded bg-cyan-600 text-xs font-medium text-white">
            Export PDF
          </a>
        </div>
      </div>

      {error && <div className="rounded border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

      {/* 2. Public Dataset Explorer */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <h3 className="text-sm font-semibold text-cyan-300">2. Public Side-Channel Dataset Catalog</h3>
        <div className="overflow-auto rounded border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400">
              <tr>
                <th className="p-2">Dataset</th>
                <th className="p-2">License</th>
                <th className="p-2">Format</th>
                <th className="p-2">Size (MB)</th>
                <th className="p-2">Status</th>
                <th className="p-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {catalog.map((c) => (
                <tr key={String(c.dataset_key)} className="hover:bg-slate-800/40">
                  <td className="p-2 text-slate-200">{String(c.name)}</td>
                  <td className="p-2 text-slate-400">{String(c.license)}</td>
                  <td className="p-2 text-cyan-300">{String(c.format)}</td>
                  <td className="p-2 text-slate-300">{String(c.approx_size_mb)}</td>
                  <td className="p-2">{c.present_locally ? "Present Locally" : "Not Downloaded"}</td>
                  <td className="p-2 flex gap-1">
                    <button
                      type="button"
                      onClick={() => void handleAcquireCheck(String(c.dataset_key), false)}
                      className="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300 hover:bg-cyan-500/30"
                    >
                      Check
                    </button>
                    {!c.present_locally && Number(c.approx_size_mb) <= 500 && String(c.download_url).includes("zenodo") && (
                      <button
                        type="button"
                        onClick={() => void handleAcquireCheck(String(c.dataset_key), true)}
                        className="px-2 py-0.5 rounded bg-emerald-600/30 text-emerald-300 hover:bg-emerald-600/50"
                      >
                        Approve &amp; Download
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {acqResult && (
          <pre className="text-[11px] bg-slate-950 p-2 rounded border border-slate-800 overflow-auto text-slate-300">
            {JSON.stringify(acqResult, null, 2)}
          </pre>
        )}
      </section>

      {/* 3 & 4. Dataset Registration & Trace Visualization */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">3. Dataset Import & Validation Studio</h3>
          <div className="flex gap-2 text-xs">
            <input value={filePath} onChange={(e) => setFilePath(e.target.value)} className="flex-1 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200" />
            <button type="button" onClick={() => void handleRegister()} className="px-3 py-1 rounded bg-cyan-600 text-white font-medium">
              Validate & Register
            </button>
          </div>
          <select
            value={selectedDatasetId}
            onChange={(e) => setSelectedDatasetId(e.target.value)}
            className="w-full rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-xs text-slate-200"
          >
            <option value="">Select Registered Dataset...</option>
            {datasets.map((d) => (
              <option key={String(d.dataset_id)} value={String(d.dataset_id)}>
                {String(d.name)} ({String(d.trace_count)}x{String(d.trace_length)})
              </option>
            ))}
          </select>
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">4. Trace Waveform Preview</h3>
          {traceChartData.length > 0 ? (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={traceChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="sample" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Line type="monotone" dataKey="amplitude" stroke="#22d3ee" dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Register or select a validated trace dataset to inspect waveform samples.</p>
          )}
        </section>
      </div>

      {/* 5 & 6. Statistical Leakage Lab */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-cyan-300">5 & 6. Statistical Leakage Analysis (TVLA / SNR / NICV)</h3>
          <div className="flex gap-2 text-xs">
            <select value={statMethod} onChange={(e) => setStatMethod(e.target.value as "tvla" | "snr" | "nicv")} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200">
              <option value="tvla">Welch TVLA</option>
              <option value="snr">Signal-to-Noise Ratio (SNR)</option>
              <option value="nicv">Normalized Inter-Class Variance (NICV)</option>
            </select>
            <button type="button" onClick={() => void handleRunStat()} disabled={!selectedDatasetId} className="px-3 py-1 rounded bg-amber-600 disabled:opacity-40 text-white font-medium">
              Run Analysis
            </button>
          </div>
        </div>
        {statResult && (
          <div className="space-y-2 text-xs">
            <p className="text-slate-300">
              Method: <strong>{String(statResult.method).toUpperCase()}</strong> | Max Score: <strong className="text-rose-300">{String(statResult.max_score)}</strong> | Threshold:{" "}
              <strong>{String(statResult.threshold)}</strong> | Exceeding Points: <strong>{String(statResult.leakage_points_count)}</strong>
            </p>
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={statChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="sample" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Line type="monotone" dataKey="score" stroke="#f59e0b" dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}
      </section>

      {/* 7, 8, 9, 10. Classical ML & Deep Learning + Attribution */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300">7–9. Classical ML & Deep Learning Lab</h3>
            <div className="flex gap-2 text-xs">
              <select value={modelFamily} onChange={(e) => setModelFamily(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200">
                <option value="nearest_centroid">Nearest Centroid (Classical)</option>
                <option value="logistic_regression">Logistic Regression (Classical)</option>
                <option value="mlp">PyTorch MLP</option>
                <option value="1d_cnn">PyTorch 1D-CNN</option>
                <option value="autoencoder">PyTorch Autoencoder</option>
              </select>
              <button type="button" onClick={() => void handleTrain()} disabled={!selectedDatasetId} className="px-3 py-1 rounded bg-emerald-600 disabled:opacity-40 text-white font-medium">
                Train & Evaluate
              </button>
            </div>
          </div>
          {trainResult && (
            <pre className="text-[11px] bg-slate-950 p-2 rounded border border-slate-800 overflow-auto text-slate-300">
              {JSON.stringify({ split_strategy: trainResult.split_strategy, metrics: trainResult.metrics, warnings: trainResult.warnings }, null, 2)}
            </pre>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-300">10. Leakage Sample Attribution</h3>
          {attrChartData.length > 0 ? (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={attrChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="sample" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Line type="monotone" dataKey="attribution" stroke="#10b981" dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Train a classical or PyTorch model to inspect per-sample sensitivity attribution.</p>
          )}
        </section>
      </div>

      {/* 11 & 12. Defensive Assessment & Experiment History */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-cyan-300">11 & 12. Defensive Assessment & Registered Models</h3>
          <button type="button" onClick={() => void handleAssess()} disabled={!selectedDatasetId} className="px-3 py-1 rounded bg-cyan-600 disabled:opacity-40 text-xs text-white font-medium">
            Generate Defensive Assessment
          </button>
        </div>
        <p className="text-xs text-slate-400">
          Persisted Experiments: <strong>{experiments.length}</strong> | Registered Side-Channel Models: <strong>{models.length}</strong>
        </p>
        {modelCompareData.length > 0 && (
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={modelCompareData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="method" stroke="#94a3b8" fontSize={10} />
                <YAxis domain={[0, 1]} stroke="#94a3b8" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Bar dataKey="accuracy" fill="#22d3ee" name="Held-Out Accuracy" />
                <Bar dataKey="f1" fill="#10b981" name="F1 Macro" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
        {assessment && (
          <pre className="text-[11px] bg-slate-950 p-2 rounded border border-slate-800 overflow-auto text-slate-300">
            {JSON.stringify(assessment, null, 2)}
          </pre>
        )}
      </section>

      {/* 13. Phase 5.12 AES_HD Scientific Validation & Audit */}
      {aesHdAudit && (
        <section className="rounded-lg border border-emerald-800/60 bg-slate-900/70 p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-emerald-300">
                13. Phase 5.12 AES_HD Scientific Validation &amp; Split-Protocol Audit
              </h3>
              <p className="text-xs text-slate-400">
                Full 50,000-trace AES-128 consistency check, multiple-comparison TVLA stability (Bonferroni/FDR), and split-protocol evaluation.
              </p>
            </div>
            <span className="px-2 py-1 rounded bg-emerald-950/70 border border-emerald-700/60 text-[11px] text-emerald-200">
              50,000/50,000 AES-128 Verified | 0 NaN/Inf/Duplicates
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="rounded border border-slate-800 bg-slate-950/60 p-3 space-y-2">
              <h4 className="text-xs font-semibold text-cyan-300">TVLA &amp; Multiple-Comparison Stability (H1 vs H4)</h4>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={["5000", "10000", "20000"].map((n) => {
                      const tvla = aesHdAudit.tvla_stability as Record<string, Record<string, Record<string, number>>>;
                      return {
                        traces: n,
                        h1_max_t: tvla?.H1_plaintext_byte0_LSB?.[n]?.max_abs_t ?? 0,
                        h4_max_t: tvla?.H4_last_round_HD11_ge5_vs_le3?.[n]?.max_abs_t ?? 0,
                      };
                    })}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="traces" stroke="#94a3b8" fontSize={10} />
                    <YAxis domain={[0, 5]} stroke="#94a3b8" fontSize={10} />
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                    <Bar dataKey="h1_max_t" fill="#22d3ee" name="H1 Plaintext LSB max |t|" />
                    <Bar dataKey="h4_max_t" fill="#f59e0b" name="H4 Last-Round HD11 max |t|" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <p className="text-[11px] text-slate-400">
                At 20,000 traces, H1 reaches max |t|=4.1817 (2 Bonferroni-significant &amp; 43 BH-FDR points, Cohen&apos;s d=0.0591).
              </p>
            </div>

            <div className="rounded border border-slate-800 bg-slate-950/60 p-3 space-y-2">
              <h4 className="text-xs font-semibold text-cyan-300">Split-Protocol Accuracy Comparison (H1, 5,000 traces)</h4>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={["nearest_centroid", "logistic_regression", "random_forest", "mlp", "1d_cnn"].map((m) => {
                      const sp = aesHdAudit.split_protocols_h1 as Record<string, { models?: Record<string, { accuracy?: number }> }>;
                      return {
                        model: m,
                        contiguous: sp?.contiguous_75_25?.models?.[m]?.accuracy ?? 0,
                        stratified: sp?.stratified_randomized_75_25?.models?.[m]?.accuracy ?? 0,
                        time_block: sp?.time_block_early_test?.models?.[m]?.accuracy ?? 0,
                      };
                    })}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="model" stroke="#94a3b8" fontSize={10} />
                    <YAxis domain={[0.4, 0.6]} stroke="#94a3b8" fontSize={10} />
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                    <Bar dataKey="contiguous" fill="#22d3ee" name="Contiguous 75/25" />
                    <Bar dataKey="stratified" fill="#10b981" name="Stratified 75/25" />
                    <Bar dataKey="time_block" fill="#a855f7" name="Time-Block" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <p className="text-[11px] text-slate-400">
                All 95% Wilson CIs span ~0.50; permutation region overlap with top-10 TVLA peaks is 0/5.
              </p>
            </div>
          </div>

          <p className="text-[11px] text-amber-300/90 border border-amber-700/40 bg-amber-950/30 rounded px-3 py-2">
            {String(aesHdAudit.pqc_disclaimer || "AES_HD is an AES-128 FPGA hardware power-trace dataset. Findings do not generalize to ML-KEM, ML-DSA, or SLH-DSA.")}
          </p>
        </section>
      )}
    </div>
  );
}
