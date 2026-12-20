import { useState } from "react";
import { api } from "../services/api";

export function ReportsPage() {
  const [reportData, setReportData] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const generateReport = async () => {
    setBusy(true);
    setError(null);
    try {
      const payload = await api.compileReport();
      setReportData(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to compile report");
    } finally {
      setBusy(false);
    }
  };

  const downloadJson = () => {
    if (!reportData) return;
    const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `quantumshield-report-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Reports &amp; Research Insights</h2>
          <p className="text-sm text-slate-400 mt-1">
            Export real stored project data as JSON, CSV (tabular benchmarks), or PDF research report.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={generateReport}
            className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white"
          >
            {busy ? "Compiling..." : "Compile Live Audit Report"}
          </button>
          <a
            href={api.getReportCsvUrl()}
            download="quantumshield-benchmarks.csv"
            className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
          >
            Download CSV
          </a>
          <a
            href={api.getReportPdfUrl()}
            download="quantumshield-research-report.pdf"
            className="px-3 py-1.5 rounded bg-emerald-700 hover:bg-emerald-600 text-xs font-medium text-white"
          >
            Download PDF
          </a>
          {reportData && (
            <button
              type="button"
              onClick={downloadJson}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
            >
              Download JSON
            </button>
          )}
        </div>
      </header>

      {error && <div className="text-xs text-rose-400">{error}</div>}

      {reportData ? (
        <div className="space-y-4">
          <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200">
            {String(reportData.provenance_notice)}
          </div>
          <pre className="rounded-lg border border-slate-800 bg-slate-900/80 p-4 text-xs text-slate-200 overflow-auto max-h-[520px]">
            {JSON.stringify(reportData, null, 2)}
          </pre>
        </div>
      ) : (
        <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-6 text-xs text-slate-400">
          Click &ldquo;Compile Live Audit Report&rdquo; to preview all stored measured, AI, and simulated records, or use
          the CSV / PDF export buttons above.
        </div>
      )}
    </div>
  );
}
