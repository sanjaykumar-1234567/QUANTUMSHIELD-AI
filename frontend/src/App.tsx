import { useCallback, useEffect, useState } from "react";
import { AppShell } from "./layouts/AppShell";
import { AiIntelligencePage } from "./pages/AiIntelligencePage";
import { AssetGraphPage } from "./pages/AssetGraphPage";
import { BenchmarkLabPage } from "./pages/BenchmarkLabPage";
import { CommandCenterPage } from "./pages/CommandCenterPage";
import { CryptoIntelligencePage } from "./pages/CryptoIntelligencePage";
import { DecisionIntelligencePage } from "./pages/DecisionIntelligencePage";
import { EnterpriseAgilityPage } from "./pages/EnterpriseAgilityPage";
import { IntegrityLabPage } from "./pages/IntegrityLabPage";
import { LeaklabPage } from "./pages/LeaklabPage";
import { MigrationSimPage } from "./pages/MigrationSimPage";
import { DigitalTwinPage } from "./pages/DigitalTwinPage";
import { CbomPage } from "./pages/CbomPage";
import { PolicyEnginePage } from "./pages/PolicyEnginePage";
import { ProtocolLabPage } from "./pages/ProtocolLabPage";
import { ProtoguardPage } from "./pages/ProtoguardPage";
import { ReportsPage } from "./pages/ReportsPage";
import { ResearchHubPage } from "./pages/ResearchHubPage";
import { SideChannelLabPage } from "./pages/SideChannelLabPage";
import { SignsentryPage } from "./pages/SignsentryPage";
import { api } from "./services/api";
import type { CryptoStandard, HealthResponse, PqcCapabilities, SummaryResponse } from "./types/api";

export function App() {
  const [activeId, setActiveId] = useState("command-center");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [summary, setSummary] = useState<SummaryResponse | null>(null);
  const [capabilities, setCapabilities] = useState<PqcCapabilities | null>(null);
  const [standards, setStandards] = useState<CryptoStandard[]>([]);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(() => {
    setError(null);
    Promise.all([
      api.getHealth(),
      api.getSummary(),
      api.getBenchmarkCapabilities(),
      api.getStandards(),
    ])
      .then(([h, sum, cap, std]) => {
        setHealth(h);
        setSummary(sum);
        setCapabilities(cap);
        setStandards(std.standards);
      })
      .catch((err) => {
        setHealth(null);
        setError(err instanceof Error ? err.message : "Failed to reach backend");
      });
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const renderPage = () => {
    switch (activeId) {
      case "command-center":
        return (
          <CommandCenterPage
            health={health}
            summary={summary}
            capabilities={capabilities}
            error={error}
            onRefresh={refresh}
          />
        );
      case "research-hub":
        return <ResearchHubPage />;
      case "enterprise-agility":
        return <EnterpriseAgilityPage />;
      case "decision-intel":
        return <DecisionIntelligencePage />;
      case "crypto-intelligence":
        return <CryptoIntelligencePage standards={standards} />;
      case "benchmark-lab":
        return <BenchmarkLabPage capabilities={capabilities} />;
      case "ai-intelligence":
        return <AiIntelligencePage />;
      case "asset-graph":
        return <AssetGraphPage />;
      case "protocol-lab":
        return <ProtocolLabPage />;
      case "protoguard":
        return <ProtoguardPage />;
      case "migration-sim":
        return <MigrationSimPage />;
      case "digital-twin":
        return <DigitalTwinPage />;
      case "cbom":
        return <CbomPage />;
      case "policy-engine":
        return <PolicyEnginePage />;
      case "integrity-lab":
        return <IntegrityLabPage />;
      case "signsentry":
        return <SignsentryPage />;
      case "side-channel-lab":
        return <SideChannelLabPage />;
      case "leaklab":
        return <LeaklabPage />;
      case "reports":
      default:
        return <ReportsPage />;
    }
  };

  return (
    <AppShell
      activeId={activeId}
      onSelect={setActiveId}
      backendStatus={health?.status ?? (error ? "offline" : "checking")}
      onBackendChange={refresh}
    >
      {renderPage()}
    </AppShell>
  );
}

export default App;
