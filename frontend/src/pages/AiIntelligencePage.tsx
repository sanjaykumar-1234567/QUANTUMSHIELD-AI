import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../services/api";
import type { AiExperiment } from "../types/api";

export function AiIntelligencePage() {
  const [datasets, setDatasets] = useState<Array<Record<string, unknown>>>([]);
  const [experiments, setExperiments] = useState<AiExperiment[]>([]);
  const [models, setModels] = useState<Array<Record<string, unknown>>>([]);
  const [predictions, setPredictions] = useState<Array<Record<string, unknown>>>([]);
  const [comparison, setComparison] = useState<Record<string, unknown> | null>(null);
  const [iforestResult, setIforestResult] = useState<Record<string, unknown> | null>(null);
  const [anomalyHistory, setAnomalyHistory] = useState<Array<Record<string, unknown>>>([]);
  const [contamination, setContamination] = useState(0.1);
  const [lastLiveRun, setLastLiveRun] = useState<Record<string, unknown> | null>(null);
  const [dlCaps, setDlCaps] = useState<{ available: boolean; torch_version: string | null; error: string | null } | null>(null);
  const [dlModels, setDlModels] = useState<Array<Record<string, unknown>>>([]);
  const [mlpResult, setMlpResult] = useState<Record<string, unknown> | null>(null);
  const [aeResult, setAeResult] = useState<Record<string, unknown> | null>(null);
  const [cnnReadiness, setCnnReadiness] = useState<Record<string, unknown> | null>(null);

  // Inference state
  const [predTask, setPredTask] = useState<"benchmark_latency_regression" | "migration_priority_prediction">(
    "benchmark_latency_regression"
  );
  const [predFamily, setPredFamily] = useState<"xgboost" | "random_forest">("xgboost");
  const [latFeatures, setLatFeatures] = useState({
    primitive_type_code: 0,
    operation_code: 3,
    public_key_bytes: 1184,
    private_key_bytes: 2400,
    artifact_bytes: 1088,
  });
  const [migFeatures, setMigFeatures] = useState({
    criticality_level: 2,
    dependencies_count: 3,
    before_risk_score: 90,
    estimated_effort_days: 8,
  });
  const [predResult, setPredResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = () => {
    api.getAiDatasets().then((d) => setDatasets(d.datasets)).catch(() => {});
    api.getAiExperiments().then((e) => setExperiments(e.experiments)).catch(() => {});
    api.getAiModels().then((m) => setModels(m.models)).catch(() => {});
    api.getAiPredictions().then((p) => setPredictions(p.predictions)).catch(() => {});
    api.getAnomalyHistory().then((a) => setAnomalyHistory(a.runs)).catch(() => {});
    api.getDlCapabilities().then(setDlCaps).catch(() => {});
    api.getDlModels().then((m) => setDlModels(m.models)).catch(() => {});
    api.getDlSideChannelReadiness().then(setCnnReadiness).catch(() => {});
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleTrainLatency = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.trainLatencyExperiment(42);
      setLastLiveRun(res as unknown as Record<string, unknown>);
      if (res.status === "insufficient_data") {
        setError(res.message ?? "Insufficient benchmark data. Run Benchmark Laboratory first.");
      }
      loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Training failed");
    } finally {
      setBusy(false);
    }
  };

  const handleTrainPriority = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.trainMigrationPriorityExperiment(42);
      setLastLiveRun(res as unknown as Record<string, unknown>);
      if (res.status === "insufficient_data") {
        setError(res.message ?? "Run Adaptive Migration Simulator first.");
      }
      loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Training failed");
    } finally {
      setBusy(false);
    }
  };

  const handleCompareModels = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.compareModels(42);
      setComparison(res);
      loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Model comparison failed");
    } finally {
      setBusy(false);
    }
  };

  const handleIsolationForest = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.trainIsolationForest(contamination, 42);
      setIforestResult(res);
      loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Isolation Forest failed");
    } finally {
      setBusy(false);
    }
  };

  const handlePredict = async () => {
    setBusy(true);
    setError(null);
    try {
      const features = predTask === "benchmark_latency_regression" ? latFeatures : migFeatures;
      const res = await api.predictWithModel({
        task_name: predTask,
        features,
        model_family: predTask === "benchmark_latency_regression" ? predFamily : "xgboost",
      });
      setPredResult(res);
      loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Prediction failed");
    } finally {
      setBusy(false);
    }
  };

  const handleTrainMlp = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.trainDlMlp(120, 15, 42);
      setMlpResult(res);
      loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "MLP training failed");
    } finally {
      setBusy(false);
    }
  };

  const handleTrainAe = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.trainDlAutoencoder(contamination, 80, 42);
      setAeResult(res);
      loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Autoencoder training failed");
    } finally {
      setBusy(false);
    }
  };

  const latest = experiments[0];
  const shapObj = latest?.shap_summary ?? latest?.shap_mean_abs ?? null;
  const shapChart = shapObj
    ? Object.entries(shapObj).map(([feature, val]) => ({ feature, meanAbsShap: val }))
    : [];

  const predExpl = predResult?.explanation as Record<string, unknown> | undefined;
  const predShap = (predExpl?.feature_contributions as Record<string, number> | undefined) ?? null;
  const predGlobalImp = (predExpl?.feature_importances_global as Record<string, number> | undefined) ?? null;
  const predChart = (predShap ?? predGlobalImp)
    ? Object.entries((predShap ?? predGlobalImp) as Record<string, number>).map(([feature, val]) => ({
        feature,
        value: val,
      }))
    : [];

  const compModels = (comparison?.models as Array<Record<string, unknown>> | undefined) ?? [];
  const ifAnomalies = (iforestResult?.anomalies as Array<Record<string, unknown>> | undefined) ?? [];
  const cv = lastLiveRun?.cv_summary as Record<string, unknown> | undefined;
  const sizeWarn = (comparison?.dataset_size_warning ?? lastLiveRun?.dataset_size_warning) as string | undefined;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">AI Intelligence &amp; Model Registry</h2>
          <p className="text-sm text-slate-400 mt-1">
            Persistent XGBoost, Random Forest, Isolation Forest, Ridge/Mean baselines, and TreeSHAP inference.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={handleCompareModels}
            className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white"
          >
            Compare All Models
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleTrainLatency}
            className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200"
          >
            Train Latency XGB
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleTrainPriority}
            className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200"
          >
            Train Priority XGB
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleIsolationForest}
            className="px-3 py-1.5 rounded bg-amber-700 hover:bg-amber-600 text-xs font-medium text-white"
          >
            Run Isolation Forest
          </button>
        </div>
      </header>

      {error && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/20 p-3 text-xs text-amber-200">
          {error}
        </div>
      )}

      {sizeWarn && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/20 p-3 text-xs text-amber-200">
          <strong>Dataset-Size Warning:</strong> {sizeWarn}
        </div>
      )}

      {/* Side-by-Side Model Comparison */}
      {compModels.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">
              Side-by-Side Model Comparison (n={String(comparison?.dataset_size)}, {String(comparison?.distinct_groups)} groups)
            </h3>
            <span className="text-xs text-slate-400">Identical group-aware 75/25 split &amp; 5-fold CV</span>
          </div>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={compModels}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="model_name" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Legend />
                <Bar dataKey="mae_ms" name="Test MAE (ms)" fill="#22d3ee" />
                <Bar dataKey="rmse_ms" name="Test RMSE (ms)" fill="#f59e0b" />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">Model</th>
                  <th className="py-2 pr-3">Version</th>
                  <th className="py-2 pr-3">MAE (ms)</th>
                  <th className="py-2 pr-3">RMSE (ms)</th>
                  <th className="py-2 pr-3">R&sup2;</th>
                  <th className="py-2 pr-3">CV MAE</th>
                  <th className="py-2 pr-3">Train / Inf (ms)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {compModels.map((m) => (
                  <tr key={String(m.model_name)}>
                    <td className="py-2 pr-3 font-medium text-slate-200">{String(m.model_name)}</td>
                    <td className="py-2 pr-3 text-cyan-300">{String(m.version)}</td>
                    <td className="py-2 pr-3">{String(m.mae_ms)}</td>
                    <td className="py-2 pr-3">{String(m.rmse_ms)}</td>
                    <td className="py-2 pr-3">{String(m.r2)}</td>
                    <td className="py-2 pr-3">{m.cv_mae_mean !== null ? String(m.cv_mae_mean) : "—"}</td>
                    <td className="py-2 pr-3">
                      {String(m.train_ms ?? "—")} / {String(m.inference_ms ?? "—")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Isolation Forest Anomaly Detection */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">Isolation Forest Anomaly Detection</h3>
            <p className="text-[11px] text-amber-300/90">
              Statistical outliers in benchmark telemetry do NOT indicate confirmed cryptographic vulnerabilities.
            </p>
          </div>
          <label className="text-xs text-slate-300 flex items-center gap-2">
            Contamination:
            <input
              type="number"
              step={0.05}
              min={0.05}
              max={0.4}
              value={contamination}
              onChange={(e) => setContamination(Number(e.target.value))}
              className="w-16 rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-100"
            />
          </label>
        </div>

        {ifAnomalies.length > 0 && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="h-52">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={ifAnomalies.map((a) => ({ label: `${a.algorithm} (${a.operation})`, score: a.anomaly_score }))}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="label" tick={{ fill: "#94a3b8", fontSize: 9 }} />
                  <YAxis domain={[0, 1]} tick={{ fill: "#94a3b8", fontSize: 10 }} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Bar dataKey="score" name="Anomaly Score" fill="#f43f5e" />
                </BarChart>
              </ResponsiveContainer>
            </div>
            <ul className="space-y-1.5 text-xs text-slate-300">
              {ifAnomalies.slice(0, 6).map((a, idx) => (
                <li key={idx} className="rounded border border-slate-800 bg-slate-950/70 p-2">
                  <div className="flex justify-between font-medium">
                    <span className="text-rose-300">{String(a.algorithm)} ({String(a.operation)})</span>
                    <span>score={String(a.anomaly_score)} | {String(a.mean_ms)} ms</span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    Feature z-scores: {JSON.stringify(a.feature_z_contributions)}
                  </div>
                </li>
              ))}
            </ul>
          </div>
        )}

        {anomalyHistory.length > 0 && (
          <div className="text-xs text-slate-400 border-t border-slate-800 pt-2">
            Anomaly History ({anomalyHistory.length} runs): Latest flagged{" "}
            <span className="text-slate-200">{String((anomalyHistory[0].metrics as Record<string, unknown>)?.anomalies_flagged ?? 0)}</span> of{" "}
            {String((anomalyHistory[0].metrics as Record<string, unknown>)?.records_evaluated ?? 0)} records.
          </div>
        )}
      </section>

      {/* Registered Models Inventory */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <h3 className="text-sm font-semibold text-white">Registered Model Inventory ({models.length})</h3>
        {models.length === 0 ? (
          <p className="text-xs text-slate-400">
            No serialized models registered yet. Train or compare models above to register versioned artifacts.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">Model</th>
                  <th className="py-2 pr-3">Ver</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Task</th>
                  <th className="py-2 pr-3">Metrics</th>
                  <th className="py-2 pr-3">SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {models.map((m) => (
                  <tr key={String(m.model_id)}>
                    <td className="py-2 pr-3 font-medium text-slate-200">{String(m.model_name)}</td>
                    <td className="py-2 pr-3 text-cyan-300">v{String(m.version)}</td>
                    <td className="py-2 pr-3">
                      <span className={m.status === "active" ? "text-emerald-400" : "text-slate-500"}>
                        {String(m.status)}
                      </span>
                    </td>
                    <td className="py-2 pr-3 text-slate-300">{String(m.task_name)}</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">{JSON.stringify(m.metrics)}</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">{String(m.sha256).slice(0, 12)}...</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Live Inference Console */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">Live Model Inference</h3>
            <div className="flex gap-2">
              <select
                value={predTask}
                onChange={(e) => setPredTask(e.target.value as "benchmark_latency_regression" | "migration_priority_prediction")}
                className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-xs text-slate-200"
              >
                <option value="benchmark_latency_regression">Benchmark Latency (ms)</option>
                <option value="migration_priority_prediction">Migration Priority Score</option>
              </select>
              {predTask === "benchmark_latency_regression" && (
                <select
                  value={predFamily}
                  onChange={(e) => setPredFamily(e.target.value as "xgboost" | "random_forest")}
                  className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-xs text-slate-200"
                >
                  <option value="xgboost">XGBoost (.ubj)</option>
                  <option value="random_forest">Random Forest (.json)</option>
                </select>
              )}
            </div>
          </div>

          {predTask === "benchmark_latency_regression" ? (
            <div className="grid grid-cols-2 gap-2 text-xs">
              {Object.entries(latFeatures).map(([k, v]) => (
                <label key={k} className="space-y-1 text-slate-400">
                  <span>{k}</span>
                  <input
                    type="number"
                    value={v}
                    onChange={(e) => setLatFeatures((p) => ({ ...p, [k]: Number(e.target.value) }))}
                    className="w-full rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-100"
                  />
                </label>
              ))}
            </div>
          ) : (
            <div className="grid grid-cols-2 gap-2 text-xs">
              {Object.entries(migFeatures).map(([k, v]) => (
                <label key={k} className="space-y-1 text-slate-400">
                  <span>{k}</span>
                  <input
                    type="number"
                    value={v}
                    onChange={(e) => setMigFeatures((p) => ({ ...p, [k]: Number(e.target.value) }))}
                    className="w-full rounded bg-slate-950 border border-slate-700 px-2 py-1 text-slate-100"
                  />
                </label>
              ))}
            </div>
          )}

          <button
            type="button"
            disabled={busy}
            onClick={handlePredict}
            className="px-4 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-medium text-white"
          >
            {busy ? "Predicting..." : "Run Verified Prediction"}
          </button>

          {predResult && (
            <div className="rounded border border-slate-800 bg-slate-950/70 p-3 text-xs space-y-1">
              <div className="text-base font-semibold text-cyan-300">
                Predicted: {String(predResult.predicted_value)} {String(predResult.unit)}
              </div>
              <div className="text-slate-400">
                Inference: {String(predResult.execution_ms)} ms
                {predExpl?.expected_value !== undefined && ` | Baseline: ${String(predExpl.expected_value)}`}
                {predExpl?.shap_consistent !== null && ` | SHAP Consistent: ${String(predExpl?.shap_consistent)}`}
              </div>
              <div className="text-amber-300/90 text-[11px]">{String(predExpl?.attribution_notice)}</div>
            </div>
          )}
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="text-sm font-semibold text-white mb-3">
            {predChart.length > 0 ? "Per-Prediction Feature Attribution" : "Prediction Attributions"}
          </h3>
          {predChart.length > 0 ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={predChart} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                  <YAxis dataKey="feature" type="category" width={135} tick={{ fill: "#94a3b8", fontSize: 10 }} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Bar dataKey="value" name="Attribution" fill="#34d399" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Run a prediction on the left to inspect feature attributions.</p>
          )}
        </div>
      </section>

      {/* Prediction History & Dataset Audit */}
      {predictions.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h3 className="text-sm font-semibold text-white">Recent Prediction History ({predictions.length})</h3>
          <ul className="space-y-1 text-xs text-slate-300">
            {predictions.slice(0, 6).map((p) => (
              <li key={String(p.prediction_id)} className="flex justify-between border-b border-slate-800/60 py-1">
                <span>
                  {String(p.target_entity)} (model v{String(p.model_version ?? "?")})
                </span>
                <span className="text-cyan-300 font-mono">
                  {String(p.predicted_value)} ({String(p.execution_ms ?? "—")} ms)
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2">
        <h3 className="text-sm font-semibold text-white">Dataset Suitability Audit</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {datasets.map((ds, i) => (
            <div key={i} className="rounded border border-slate-800 bg-slate-950/60 p-3 text-xs space-y-1">
              <div className="font-semibold text-slate-200">{String(ds.name)}</div>
              <div className="text-slate-400">
                Local present: {ds.local_present ? "Yes" : "No"}
                {ds.record_count !== undefined ? ` (${String(ds.record_count)} rows)` : ""}
              </div>
              <div className={ds.supports_supervised_learning ? "text-emerald-400" : "text-amber-400"}>
                Supervised ready: {ds.supports_supervised_learning ? "Yes" : "No"}
              </div>
            </div>
          ))}
        </div>
      </section>

      {latest && (
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Latest Experiment: {latest.model_family} ({latest.task_name})
            </h3>
            <div className="grid grid-cols-2 gap-2 text-xs">
              {Object.entries(latest.metrics ?? {}).map(([k, v]) => (
                <div key={k} className="rounded bg-slate-950/70 p-2 border border-slate-800">
                  <div className="text-slate-400">{k}</div>
                  <div className="text-base font-semibold text-cyan-300">{String(v)}</div>
                </div>
              ))}
            </div>
            {cv && Number(cv.folds ?? 0) > 0 && (
              <div className="rounded bg-slate-950/70 p-2 border border-slate-800 text-xs text-slate-300">
                <strong>{String(cv.folds)}-Fold Group CV:</strong> MAE = {String(cv.cv_mae_mean)} &plusmn;{" "}
                {String(cv.cv_mae_std)} (95% CI: {JSON.stringify(cv.cv_mae_ci95)})
              </div>
            )}
            <p className="text-[11px] text-slate-400">
              Seed: {latest.random_seed} | Train: {latest.train_size} | Test: {latest.test_size}
            </p>
            {latest.limitations && (
              <p className="text-[11px] text-amber-300/90 border-t border-slate-800 pt-2">
                {latest.limitations}
              </p>
            )}
          </div>

          {shapChart.length > 0 && (
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
              <h3 className="text-sm font-semibold text-white mb-3">Experiment Mean |SHAP| Attributions</h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={shapChart} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis type="number" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                    <YAxis dataKey="feature" type="category" width={135} tick={{ fill: "#94a3b8", fontSize: 10 }} />
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                    <Bar dataKey="meanAbsShap" name="Mean |SHAP|" fill="#22d3ee" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </section>
      )}

      {/* Deep Learning Research Engine */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-white">Deep Learning Research Engine (PyTorch CPU)</h3>
            <p className="text-xs text-slate-400">
              {dlCaps?.available
                ? `Active: PyTorch ${dlCaps.torch_version} (CPU) — Train-only StandardScaler & group-aware splits`
                : `Unavailable on this host (${dlCaps?.error ?? "no torch"}). Switch to Docker PQC (:8001) for DL execution.`}
            </p>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={busy || !dlCaps?.available}
              onClick={handleTrainMlp}
              className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white"
            >
              Train PyTorch MLP
            </button>
            <button
              type="button"
              disabled={busy || !dlCaps?.available}
              onClick={handleTrainAe}
              className="px-3 py-1.5 rounded bg-amber-700 hover:bg-amber-600 disabled:opacity-50 text-xs font-medium text-white"
            >
              Train Autoencoder
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {mlpResult && Array.isArray(mlpResult.train_loss_history) && (
            <div className="rounded border border-slate-800 bg-slate-950/60 p-3 space-y-2">
              <div className="text-xs font-semibold text-white">
                MLP Training vs. Validation Loss (stopped epoch {String((mlpResult.metrics as Record<string, unknown>)?.stopped_epoch)})
              </div>
              <div className="text-[11px] text-slate-300">
                MAE: {String((mlpResult.metrics as Record<string, unknown>)?.mae_ms)} ms | R&sup2;:{" "}
                {String((mlpResult.metrics as Record<string, unknown>)?.r2)} | Mean Baseline:{" "}
                {String((mlpResult.metrics as Record<string, unknown>)?.baseline_mean_mae_ms)} ms
              </div>
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart
                    data={(mlpResult.train_loss_history as number[]).map((tr, i) => ({
                      epoch: i + 1,
                      trainLoss: tr,
                      valLoss: (mlpResult.val_loss_history as number[])[i] ?? tr,
                    }))}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="epoch" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                    <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                    <Legend />
                    <Line type="monotone" dataKey="trainLoss" name="Train MSE" stroke="#22d3ee" dot={false} />
                    <Line type="monotone" dataKey="valLoss" name="Val MSE" stroke="#f59e0b" dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {aeResult && Array.isArray(aeResult.distribution) && (
            <div className="rounded border border-slate-800 bg-slate-950/60 p-3 space-y-2">
              <div className="text-xs font-semibold text-white">
                Autoencoder Reconstruction Error (threshold MSE = {String((aeResult.metrics as Record<string, unknown>)?.threshold_mse)}, flagged ={" "}
                {String((aeResult.metrics as Record<string, unknown>)?.anomalies_flagged)})
              </div>
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={aeResult.distribution as Array<Record<string, unknown>>}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" tick={{ fill: "#94a3b8", fontSize: 8 }} />
                    <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                    <Bar dataKey="reconstruction_error" name="Recon MSE" fill="#f43f5e" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          <div className="rounded border border-slate-800 bg-slate-950/60 p-3">
            <div className="font-semibold text-slate-200 mb-1">Registered DL Models ({dlModels.length})</div>
            {dlModels.length === 0 ? (
              <p className="text-slate-500">No PyTorch checkpoints saved yet.</p>
            ) : (
              <ul className="space-y-1 text-slate-300">
                {dlModels.slice(0, 4).map((m) => (
                  <li key={String(m.model_id)} className="flex justify-between">
                    <span>{String(m.model_name)} v{String(m.version)}</span>
                    <span className="font-mono text-slate-400">{String(m.sha256).slice(0, 10)}...</span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded border border-slate-800 bg-slate-950/60 p-3">
            <div className="font-semibold text-slate-200 mb-1">1D-CNN Side-Channel Readiness</div>
            <p className="text-amber-300/90">
              Status: {String(cnnReadiness?.status ?? "checking")} — {String(cnnReadiness?.requirement ?? "")}
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
