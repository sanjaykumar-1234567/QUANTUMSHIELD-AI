import type { ReactNode } from "react";
import { getApiBase, setApiBase } from "../services/api";

export interface NavItem {
  id: string;
  label: string;
}

export const NAV_ITEMS: NavItem[] = [
  { id: "command-center", label: "Command Center" },
  { id: "research-hub", label: "RESEARCH HUB: Unified Hub" },
  { id: "enterprise-agility", label: "Enterprise Crypto-Agility" },
  { id: "decision-intel", label: "Decision Intelligence" },
  { id: "crypto-intelligence", label: "Crypto Intelligence" },
  { id: "benchmark-lab", label: "Benchmark Laboratory" },
  { id: "ai-intelligence", label: "AI Intelligence" },
  { id: "asset-graph", label: "Crypto Asset Graph" },
  { id: "protocol-lab", label: "Protocol & Handshake Lab" },
  { id: "protoguard", label: "PROTOGUARD: Protocol Intelligence" },
  { id: "migration-sim", label: "Adaptive Migration Simulator" },
  { id: "digital-twin", label: "Migration Digital Twin" },
  { id: "cbom", label: "Cryptographic BOM (CBOM)" },
  { id: "policy-engine", label: "Crypto-Agility Policies" },
  { id: "integrity-lab", label: "Quantum-Safe Integrity Lab" },
  { id: "signsentry", label: "SIGNSENTRY: Digital Integrity" },
  { id: "side-channel-lab", label: "Side-Channel Research Lab" },
  { id: "leaklab", label: "LEAKLAB AI: Side-Channel" },
  { id: "reports", label: "Reports & Insights" },
];

interface AppShellProps {
  activeId: string;
  onSelect: (id: string) => void;
  backendStatus: string;
  onBackendChange: () => void;
  children: ReactNode;
}

export function AppShell({ activeId, onSelect, backendStatus, onBackendChange, children }: AppShellProps) {
  const currentBase = getApiBase();

  return (
    <div className="min-h-screen flex bg-slate-950 text-slate-100">
      <aside className="w-64 shrink-0 h-screen sticky top-0 border-r border-slate-800 bg-slate-900/60 p-4 flex flex-col justify-between">
        <div className="flex-1 min-h-0 flex flex-col">
          <div className="mb-4 shrink-0">
            <h1 className="text-lg font-bold tracking-tight text-cyan-400">QUANTUMSHIELD AI</h1>
            <p className="text-xs text-slate-400">Phase 3 PQC Research Platform</p>
          </div>
          <nav className="sidebar-nav-scroll flex-1 min-h-0 overflow-y-auto pr-1 space-y-1">
            {NAV_ITEMS.map((item) => {
              const active = item.id === activeId;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelect(item.id)}
                  className={`w-full text-left px-3 py-2 rounded-md text-xs font-medium flex items-center justify-between transition ${
                    active
                      ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/40"
                      : "text-slate-300 hover:bg-slate-800/70"
                  }`}
                >
                  <span>{item.label}</span>
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400">
                    Active
                  </span>
                </button>
              );
            })}
          </nav>
        </div>
        <div className="pt-4 border-t border-slate-800 text-xs space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-slate-400">Backend API</span>
            <span className={`font-semibold ${backendStatus === "ok" ? "text-emerald-400" : "text-amber-400"}`}>
              {backendStatus}
            </span>
          </div>
          <select
            value={currentBase}
            onChange={(e) => {
              setApiBase(e.target.value);
              onBackendChange();
            }}
            className="w-full rounded bg-slate-950 border border-slate-700 px-2 py-1 text-[11px] text-slate-300"
          >
            <option value="http://localhost:8001">Docker PQC (:8001)</option>
            <option value="http://127.0.0.1:8000">Local Dev (:8000)</option>
          </select>
        </div>
      </aside>
      <main className="flex-1 p-6 overflow-auto">{children}</main>
    </div>
  );
}
