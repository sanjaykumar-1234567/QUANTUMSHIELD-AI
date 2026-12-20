import { useEffect, useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../services/api";

export function SideChannelLabPage() {
  const [datasetsInfo, setDatasetsInfo] = useState<Record<string, unknown> | null>(null);
  const [filePath, setFilePath] = useState("");
  const [analysis, setAnalysis] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getSideChannelDatasets().then(setDatasetsInfo).catch(() => {});
  }, []);

  const handleAnalyze = async (target?: string) => {
    const pathToUse = target ?? filePath.trim();
    if (!pathToUse) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.analyzeSideChannelTraces(pathToUse);
      setAnalysis(res);
      api.getSideChannelDatasets().then(setDatasetsInfo).catch(() => {});
    } catch (err) {
      setError(err instanceof Error ? err.message : "Trace analysis failed");
    } finally {
      setBusy(false);
    }
  };

  const discovered = (datasetsInfo?.discovered_files as Array<Record<string, unknown>> | undefined) ?? [];
  const guide = (datasetsInfo?.acquisition_guide as Array<Record<string, unknown>> | undefined) ?? [];
  const summary = analysis?.summary as Record<string, unknown> | undefined;
  const meanPrev = (summary?.mean_trace_preview as number[] | undefined) ?? [];
  const tPrev = (summary?.t_stat_preview as number[] | undefined) ?? [];

  const waveformData = meanPrev.map((v, idx) => ({
    sample: idx,
    meanTrace: v,
    tStat: tPrev[idx] ?? 0,
  }));

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-semibold text-white">Side-Channel Research Lab</h2>
        <p className="text-sm text-slate-400 mt-1">
          Defensive HDF5/NPZ power-trace inspection, z-score normalization, Welch&apos;s TVLA leakage assessment, and train/val baselines.
        </p>
      </header>

      <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex gap-2">
          <input
            type="text"
            placeholder="Path to local .h5 / .hdf5 / .npz / .npy trace file"
            value={filePath}
            onChange={(e) => setFilePath(e.target.value)}
            className="flex-1 rounded bg-slate-950 border border-slate-700 px-3 py-1.5 text-xs text-slate-100"
          />
          <button
            type="button"
            disabled={busy || !filePath.trim()}
            onClick={() => handleAnalyze()}
            className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white"
          >
            {busy ? "Analyzing..." : "Analyze Traces"}
          </button>
        </div>

        {discovered.length > 0 ? (
          <div className="text-xs space-y-1">
            <div className="text-slate-400">Local trace files detected:</div>
            <div className="flex flex-wrap gap-2">
              {discovered.map((f, i) => (
                <button
                  key={i}
                  type="button"
                  onClick={() => {
                    setFilePath(String(f.path));
                    handleAnalyze(String(f.path));
                  }}
                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300"
                >
                  {String(f.name)} ({String(f.size_mb)} MB)
                </button>
              ))}
            </div>
          </div>
        ) : (
          <div className="rounded border border-slate-800 bg-slate-950/60 p-3 text-xs space-y-2">
            <div className="font-semibold text-amber-300">No Local Trace Dataset Imported Yet</div>
            <p className="text-slate-400">
              Large side-channel datasets are never auto-downloaded and traces are never fabricated. Download manually into <code>data/raw/ascad/</code> or <code>data/raw/pqc_sca/</code>:
            </p>
            <ul className="space-y-1 text-slate-300">
              {guide.map((g, i) => (
                <li key={i}>
                  <strong>{String(g.name)}</strong> ({String(g.format)}) &rarr; <code>{String(g.target_dir)}</code>
                </li>
              ))}
            </ul>
          </div>
        )}
        {error && <p className="text-xs text-rose-400">{error}</p>}
      </section>

      {analysis && waveformData.length > 0 && (
        <section className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <div className="text-slate-400">Loaded Slice</div>
              <div className="text-lg font-semibold text-white">
                {String(analysis.trace_count)} &times; {String(analysis.trace_length)}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <div className="text-slate-400">Max |TVLA t-stat|</div>
              <div className="text-lg font-semibold text-cyan-300">{String(summary?.max_abs_t)}</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <div className="text-slate-400">POIs &gt; 4.5 Threshold</div>
              <div className="text-lg font-semibold text-amber-300">{String(summary?.points_above_4_5_threshold)}</div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <h3 className="text-sm font-semibold text-white mb-3">TVLA Welch t-Statistic &amp; Mean Trace Preview</h3>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={waveformData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="sample" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                  <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Line type="monotone" dataKey="tStat" name="TVLA t-stat" stroke="#22d3ee" dot={false} />
                  <Line type="monotone" dataKey="meanTrace" name="Mean Trace" stroke="#94a3b8" dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
