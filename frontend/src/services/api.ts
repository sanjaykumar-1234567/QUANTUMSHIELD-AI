import type {
  AiExperiment,
  BenchmarkRunResponse,
  CryptoStandard,
  GraphResponse,
  HealthResponse,
  PqcCapabilities,
  SummaryResponse,
} from "../types/api";

export function getApiBase(): string {
  const stored = typeof window !== "undefined" ? window.localStorage.getItem("qs_api_base") : null;
  return stored || import.meta.env.VITE_API_BASE_URL || "http://localhost:8001";
}

export function setApiBase(url: string): void {
  if (typeof window !== "undefined") {
    window.localStorage.setItem("qs_api_base", url);
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${getApiBase()}${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    throw new Error(`API ${res.status}: ${await res.text()}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getHealth: () => requestJson<HealthResponse>("/api/v1/health"),
  getSummary: () => requestJson<SummaryResponse>("/api/v1/summary"),
  getStandards: () =>
    requestJson<{ count: number; standards: CryptoStandard[] }>("/api/v1/crypto/standards"),
  getBenchmarkCapabilities: () => requestJson<PqcCapabilities>("/api/v1/benchmark/capabilities"),
  runBenchmark: (algorithms: string[], repetitions = 10, warmupIterations = 2) =>
    requestJson<BenchmarkRunResponse>("/api/v1/benchmark/run", {
      method: "POST",
      body: JSON.stringify({ algorithms, repetitions, warmup_iterations: warmupIterations }),
    }),
  getBenchmarkRuns: (limit = 10) =>
    requestJson<{ count: number; runs: BenchmarkRunResponse[] }>(`/api/v1/benchmark/runs?limit=${limit}`),
  scanAssets: (targetPath: string) =>
    requestJson<{ scan_id: string; files_scanned: number; findings_count: number; secrets_redacted_count: number }>(
      "/api/v1/assets/scan",
      { method: "POST", body: JSON.stringify({ target_path: targetPath }) }
    ),
  parseCertificate: (pemContent: string, label = "dashboard_input") =>
    requestJson<{ source_id: string; certificate: Record<string, unknown> }>("/api/v1/certificates/parse", {
      method: "POST",
      body: JSON.stringify({ pem_content: pemContent, label }),
    }),
  ingestCtSample: () =>
    requestJson<{ status: string; records: unknown[] }>("/api/v1/certificates/ct-sample", { method: "POST" }),
  getLatestGraph: () => requestJson<GraphResponse>("/api/v1/graph/latest"),
  buildGraph: () => requestJson<GraphResponse>("/api/v1/graph/build", { method: "POST" }),
  runSampleIntegrityScan: () =>
    requestJson<{ manifest: string; dependencies_scanned: number; results: unknown[] }>(
      "/api/v1/integrity/sample-scan",
      { method: "POST" }
    ),
  getIntegrityFindings: () =>
    requestJson<{ count: number; findings: Array<Record<string, unknown>> }>("/api/v1/integrity/findings"),
  signArtifact: (filename: string, contentText: string, algorithm: string, runTamperTest = true) =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/sign-artifact", {
      method: "POST",
      body: JSON.stringify({
        filename,
        content_text: contentText,
        algorithm,
        run_tamper_test: runTamperTest,
      }),
    }),
  getSignedArtifacts: () =>
    requestJson<{ count: number; artifacts: Array<Record<string, unknown>> }>("/api/v1/integrity/artifacts"),
  getAiDatasets: () => requestJson<{ datasets: Array<Record<string, unknown>> }>("/api/v1/ai/datasets"),
  trainLatencyExperiment: (seed = 42) =>
    requestJson<AiExperiment>(`/api/v1/ai/experiments/latency?random_seed=${seed}`, { method: "POST" }),
  trainMigrationPriorityExperiment: (seed = 42) =>
    requestJson<AiExperiment>(`/api/v1/ai/experiments/migration-priority?random_seed=${seed}`, { method: "POST" }),
  trainRandomForestExperiment: (seed = 42) =>
    requestJson<Record<string, unknown>>(`/api/v1/ai/experiments/random-forest?random_seed=${seed}`, { method: "POST" }),
  trainIsolationForest: (contamination = 0.1, seed = 42) =>
    requestJson<Record<string, unknown>>(
      `/api/v1/ai/experiments/isolation-forest?contamination=${contamination}&random_seed=${seed}`,
      { method: "POST" }
    ),
  compareModels: (seed = 42) =>
    requestJson<Record<string, unknown>>(`/api/v1/ai/compare?random_seed=${seed}`, { method: "POST" }),
  getAnomalyHistory: () =>
    requestJson<{ count: number; runs: Array<Record<string, unknown>> }>("/api/v1/ai/anomalies/history"),
  runAnomalyDetection: () =>
    requestJson<Record<string, unknown>>("/api/v1/ai/experiments/anomalies", { method: "POST" }),
  getAiExperiments: () => requestJson<{ count: number; experiments: AiExperiment[] }>("/api/v1/ai/experiments"),
  getAiModels: () => requestJson<{ count: number; models: Array<Record<string, unknown>> }>("/api/v1/ai/models"),
  predictWithModel: (payload: {
    task_name: string;
    features: Record<string, number>;
    version?: number;
    model_family?: string;
    target_entity?: string;
  }) =>
    requestJson<Record<string, unknown>>("/api/v1/ai/predict", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getAiPredictions: () => requestJson<{ count: number; predictions: Array<Record<string, unknown>> }>("/api/v1/ai/predictions"),
  getDlCapabilities: () => requestJson<{ available: boolean; torch_version: string | null; error: string | null }>("/api/v1/ai/dl/capabilities"),
  trainDlMlp: (epochs = 120, patience = 15, seed = 42) =>
    requestJson<Record<string, unknown>>(`/api/v1/ai/dl/mlp/train?epochs=${epochs}&patience=${patience}&random_seed=${seed}`, {
      method: "POST",
    }),
  predictDlMlp: (features: Record<string, number>, version?: number) =>
    requestJson<Record<string, unknown>>("/api/v1/ai/dl/mlp/predict", {
      method: "POST",
      body: JSON.stringify({ features, version }),
    }),
  trainDlAutoencoder: (contamination = 0.1, epochs = 80, seed = 42) =>
    requestJson<Record<string, unknown>>(
      `/api/v1/ai/dl/autoencoder/train?contamination=${contamination}&epochs=${epochs}&random_seed=${seed}`,
      { method: "POST" }
    ),
  getDlModels: () => requestJson<{ count: number; models: Array<Record<string, unknown>> }>("/api/v1/ai/dl/models"),
  getDlSideChannelReadiness: () => requestJson<Record<string, unknown>>("/api/v1/ai/dl/side-channel-readiness"),
  compareProtocolModes: (simulatedRttMs = 25) =>
    requestJson<{ simulated_rtt_ms: number; comparisons: Array<Record<string, unknown>> }>(
      `/api/v1/protocol/compare?simulated_rtt_ms=${simulatedRttMs}`,
      { method: "POST" }
    ),
  runProtocolKex: (mode: string, simulatedRttMs = 25) =>
    requestJson<Record<string, unknown>>("/api/v1/protocol/hybrid-kex", {
      method: "POST",
      body: JSON.stringify({ mode, simulated_rtt_ms: simulatedRttMs }),
    }),
  compareMigrationStrategies: (customAssets?: Array<Record<string, unknown>>) =>
    requestJson<{ scenarios: Array<Record<string, unknown>> }>("/api/v1/migration/compare", {
      method: "POST",
      body: JSON.stringify(customAssets ?? null),
    }),
  simulateMigration: (strategy: string, customAssets?: Array<Record<string, unknown>>) =>
    requestJson<Record<string, unknown>>("/api/v1/migration/simulate", {
      method: "POST",
      body: JSON.stringify({ strategy, custom_assets: customAssets ?? null }),
    }),
  getSideChannelDatasets: () => requestJson<Record<string, unknown>>("/api/v1/side-channel/datasets"),
  getSideChannelExperiments: () => requestJson<{ count: number; experiments: Array<Record<string, unknown>> }>("/api/v1/side-channel/experiments"),
  analyzeSideChannelTraces: (filePath: string) =>
    requestJson<Record<string, unknown>>("/api/v1/side-channel/analyze", {
      method: "POST",
      body: JSON.stringify({ file_path: filePath }),
    }),
  compileReport: () => requestJson<Record<string, unknown>>("/api/v1/reports/compile"),
  getReportCsvUrl: () => `${getApiBase()}/api/v1/reports/export.csv`,
  getReportPdfUrl: () => `${getApiBase()}/api/v1/reports/export.pdf`,
  recommendAlgorithm: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/decision/recommend", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getRecommendations: () =>
    requestJson<{ count: number; recommendations: Array<Record<string, unknown>> }>("/api/v1/decision/recommendations"),
  optimizeCandidates: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/decision/optimize", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  assessAgility: () => requestJson<Record<string, unknown>>("/api/v1/decision/agility", { method: "POST" }),
  getLatestAgility: () => requestJson<Record<string, unknown>>("/api/v1/decision/agility/latest"),
  runMigrationWhatIf: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/decision/what-if", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  analyzeProtocolTradeoffs: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/decision/protocol-tradeoffs", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getEnterpriseAssets: (algorithmFamily?: string, assetCategory?: string) => {
    const params = new URLSearchParams();
    if (algorithmFamily) params.set("algorithm_family", algorithmFamily);
    if (assetCategory) params.set("asset_category", assetCategory);
    const qs = params.toString();
    return requestJson<{ count: number; assets: Array<Record<string, unknown>> }>(
      `/api/v1/enterprise/assets${qs ? `?${qs}` : ""}`,
    );
  },
  scanEnterpriseTarget: (target_path: string) =>
    requestJson<Record<string, unknown>>("/api/v1/enterprise/scan", {
      method: "POST",
      body: JSON.stringify({ target_path }),
    }),
  importCertBundle: (pem_bundle: string, source_label: string) =>
    requestJson<Record<string, unknown>>("/api/v1/enterprise/import-certs", {
      method: "POST",
      body: JSON.stringify({ pem_bundle, source_label }),
    }),
  importInventoryRecords: (records: Array<Record<string, unknown>>, source_label: string) =>
    requestJson<Record<string, unknown>>("/api/v1/enterprise/import-inventory", {
      method: "POST",
      body: JSON.stringify({ records, source_label }),
    }),
  getEnterpriseHistory: () =>
    requestJson<{ count: number; history: Array<Record<string, unknown>> }>("/api/v1/enterprise/history"),
  assessQuantumExposure: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/enterprise/exposure", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getPolicies: () =>
    requestJson<{ count: number; policies: Array<Record<string, unknown>> }>("/api/v1/enterprise/policies"),
  createPolicy: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/enterprise/policies", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  evaluatePolicy: (policy_id?: string) =>
    requestJson<Record<string, unknown>>("/api/v1/enterprise/policies/evaluate", {
      method: "POST",
      body: JSON.stringify({ policy_id: policy_id ?? null }),
    }),
  getPolicyEvaluations: () =>
    requestJson<{ count: number; evaluations: Array<Record<string, unknown>> }>(
      "/api/v1/enterprise/policies/evaluations",
    ),
  buildPkigraph: () => requestJson<Record<string, unknown>>("/api/v1/enterprise/pkigraph/build", { method: "POST" }),
  runEnterpriseReadiness: () => requestJson<Record<string, unknown>>("/api/v1/enterprise/readiness", { method: "POST" }),
  recommendForEnterprise: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/decision/enterprise-recommend", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getProtoguardCapabilities: () => requestJson<Record<string, unknown>>("/api/v1/protocol/capabilities"),
  executeProtoguardKex: (algorithm: string) =>
    requestJson<Record<string, unknown>>("/api/v1/protocol/execute", {
      method: "POST",
      body: JSON.stringify({ algorithm }),
    }),
  benchmarkProtoguard: (algorithm: string, repetitions = 20, warmup = 3) =>
    requestJson<Record<string, unknown>>("/api/v1/protocol/benchmark", {
      method: "POST",
      body: JSON.stringify({ algorithm, repetitions, warmup }),
    }),
  getProtoguardExperiments: () => requestJson<Record<string, unknown>>("/api/v1/protocol/experiments"),
  simulateProtoguardHandshake: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/protocol/handshake/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getProtoguardProfiles: () =>
    requestJson<{ profiles: Array<Record<string, unknown>> }>("/api/v1/protocol/network/profiles"),
  compareProtoguardNetwork: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/protocol/network/compare", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  assessProtoguardCompat: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/protocol/compatibility", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  recommendProtoguard: (weights?: Record<string, number>) =>
    requestJson<Record<string, unknown>>("/api/v1/protocol/recommend", {
      method: "POST",
      body: JSON.stringify({ weights: weights ?? null }),
    }),
  getProtoguardEnterprise: () => requestJson<Record<string, unknown>>("/api/v1/protocol/enterprise"),
  linkProtoguardEnterprise: (asset_id: string, protocol_ref_id: string, notes = "") =>
    requestJson<Record<string, unknown>>(`/api/v1/protocol/enterprise/${asset_id}`, {
      method: "POST",
      body: JSON.stringify({ protocol_ref_id, ref_type: "protocol_experiment", notes }),
    }),
  getProtoguardExportUrl: (fmt: "json" | "csv" | "pdf") => `${getApiBase()}/api/v1/protocol/export.${fmt}`,
  getSignsentryCapabilities: () => requestJson<Record<string, unknown>>("/api/v1/integrity/capabilities"),
  signSignsentryDetached: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/sign", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  verifySignsentryDetached: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/verify", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getSignsentryEnvelopes: () =>
    requestJson<{ count: number; envelopes: Array<Record<string, unknown>> }>("/api/v1/integrity/envelopes"),
  batchSignSignsentry: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/batch/sign", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  buildSignsentryMerkle: (items: string[], hash_algorithm = "SHA-256") =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/merkle/build", {
      method: "POST",
      body: JSON.stringify({ items, hash_algorithm }),
    }),
  getSignsentryMerkleProof: (tree_id: string, leaf_index: number) =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/merkle/proof", {
      method: "POST",
      body: JSON.stringify({ tree_id, leaf_index }),
    }),
  verifySignsentryMerkleProof: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/merkle/verify", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  appendSignsentryLog: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/transparency/append", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  verifySignsentryLog: () => requestJson<Record<string, unknown>>("/api/v1/integrity/transparency/verify"),
  getSignsentryLogHistory: () =>
    requestJson<{ count: number; entries: Array<Record<string, unknown>> }>("/api/v1/integrity/transparency/history"),
  assessSignsentryCertTrust: (public_key_fingerprint: string, signature_valid = true) =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/certificates/assess", {
      method: "POST",
      body: JSON.stringify({ public_key_fingerprint, signature_valid }),
    }),
  benchmarkSignsentry: (algorithm: string, repetitions = 20, warmup = 3) =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/benchmark", {
      method: "POST",
      body: JSON.stringify({ algorithm, repetitions, warmup }),
    }),
  recommendSignsentry: () =>
    requestJson<Record<string, unknown>>("/api/v1/integrity/recommend", {
      method: "POST",
      body: JSON.stringify({}),
    }),
  getSignsentryEnterprise: () => requestJson<Record<string, unknown>>("/api/v1/integrity/enterprise"),
  linkSignsentryEnterprise: (asset_id: string, envelope_id: string, notes = "") =>
    requestJson<Record<string, unknown>>(`/api/v1/integrity/enterprise/${asset_id}`, {
      method: "POST",
      body: JSON.stringify({ envelope_id, notes }),
    }),
  getSignsentryExportUrl: (fmt: "json" | "csv" | "pdf") => `${getApiBase()}/api/v1/integrity/export.${fmt}`,
  getLeaklabCatalog: () => requestJson<{ catalog: Array<Record<string, unknown>> }>("/api/v1/side-channel/catalog"),
  acquireLeaklabDataset: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/side-channel/datasets/acquire", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  registerLeaklabDataset: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/side-channel/datasets/register", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  previewLeaklabDataset: (datasetId: string) =>
    requestJson<Record<string, unknown>>(`/api/v1/side-channel/datasets/${datasetId}/preview`),
  runLeaklabAnalysis: (method: "tvla" | "snr" | "nicv", payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>(`/api/v1/side-channel/analysis/${method}`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  trainLeaklabModel: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/side-channel/experiments/train", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  compareLeaklabExperiments: () =>
    requestJson<{ count: number; experiments: Array<Record<string, unknown>> }>("/api/v1/side-channel/experiments/compare"),
  getLeaklabModels: () =>
    requestJson<{ count: number; models: Array<Record<string, unknown>> }>("/api/v1/side-channel/models"),
  createLeaklabAssessment: (dataset_id: string, enterprise_asset_id?: string) =>
    requestJson<Record<string, unknown>>("/api/v1/side-channel/assessments", {
      method: "POST",
      body: JSON.stringify({ dataset_id, enterprise_asset_id: enterprise_asset_id || null }),
    }),
  getLeaklabReportUrl: (fmt: "json" | "pdf") => `${getApiBase()}/api/v1/side-channel/reports.${fmt}`,
  getAesHdScientificAudit: () => requestJson<Record<string, unknown>>("/api/v1/side-channel/aes-hd/audit"),
  getResearchOverview: () => requestJson<Record<string, unknown>>("/api/v1/research/overview"),
  getResearchProjects: () =>
    requestJson<{ count: number; projects: Array<Record<string, unknown>> }>("/api/v1/research/projects"),
  createResearchProject: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/research/projects", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  linkResearchExperiment: (projectId: string, experiment_id: string, module: string) =>
    requestJson<Record<string, unknown>>(`/api/v1/research/projects/${projectId}/experiments`, {
      method: "POST",
      body: JSON.stringify({ experiment_id, module }),
    }),
  getUnifiedExperiments: (module?: string) =>
    requestJson<{ total: number; count: number; experiments: Array<Record<string, unknown>> }>(
      `/api/v1/research/experiments${module ? `?module=${encodeURIComponent(module)}` : ""}`,
    ),
  getUnifiedDatasets: () => requestJson<Record<string, unknown>>("/api/v1/research/datasets"),
  reproduceExperiment: (experiment_id: string) =>
    requestJson<Record<string, unknown>>("/api/v1/research/reproduce", {
      method: "POST",
      body: JSON.stringify({ experiment_id }),
    }),
  compareResearchExperiments: (experiment_ids: string[], title = "Cross-Experiment Comparison") =>
    requestJson<Record<string, unknown>>("/api/v1/research/compare", {
      method: "POST",
      body: JSON.stringify({ experiment_ids, title }),
    }),
  getResearchWorkflows: () => requestJson<Record<string, unknown>>("/api/v1/research/workflows"),
  executeResearchWorkflow: (workflowType: string, project_id?: string) =>
    requestJson<Record<string, unknown>>(`/api/v1/research/workflows/${workflowType}/execute`, {
      method: "POST",
      body: JSON.stringify({ project_id: project_id || null, async_job: false }),
    }),
  assessResearchEvidence: (experiment_id: string) =>
    requestJson<Record<string, unknown>>("/api/v1/research/evidence/assess", {
      method: "POST",
      body: JSON.stringify({ experiment_id }),
    }),
  getUnifiedModels: () =>
    requestJson<{ count: number; models: Array<Record<string, unknown>> }>("/api/v1/research/models"),
  generateResearchReport: (project_id: string) =>
    requestJson<Record<string, unknown>>("/api/v1/research/reports", {
      method: "POST",
      body: JSON.stringify({ project_id }),
    }),
  getResearchExportUrl: (fmt: "csv" | "pdf") => `${getApiBase()}/api/v1/research/reports/export.${fmt}`,
  getEnterpriseCommandCenter: () => requestJson<Record<string, unknown>>("/api/v1/enterprise/command-center"),
  correlateEnterpriseRisks: () =>
    requestJson<Record<string, unknown>>("/api/v1/enterprise/risks/correlate", { method: "POST" }),
  // Phase 5.15: Digital Twin, CBOM, and Policy Engine
  getDigitalTwinState: () => requestJson<Record<string, unknown>>("/api/v1/digital-twin/state"),
  getDigitalTwinScenarios: () =>
    requestJson<{ count: number; scenarios: Array<Record<string, unknown>> }>("/api/v1/digital-twin/scenarios"),
  createDigitalTwinScenario: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/digital-twin/scenarios", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  compareDigitalTwinScenarios: (scenario_ids: string[]) =>
    requestJson<Record<string, unknown>>("/api/v1/digital-twin/compare", {
      method: "POST",
      body: JSON.stringify({ scenario_ids }),
    }),
  generateCbomSnapshot: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/cbom/generate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getCbomSnapshots: () =>
    requestJson<{ count: number; snapshots: Array<Record<string, unknown>> }>("/api/v1/cbom/snapshots"),
  getCbomSnapshotDetail: (snapshotId: string) =>
    requestJson<Record<string, unknown>>(`/api/v1/cbom/snapshots/${snapshotId}`),
  getCbomExportUrl: (snapshotId: string) => `${getApiBase()}/api/v1/cbom/snapshots/${snapshotId}/export`,
  validateCbom: (bom: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/cbom/validate", {
      method: "POST",
      body: JSON.stringify({ bom }),
    }),
  importCbom: (version_tag: string, bom: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/cbom/import", {
      method: "POST",
      body: JSON.stringify({ version_tag, bom }),
    }),
  diffCbomSnapshots: (base_snapshot_id: string, target_snapshot_id: string) =>
    requestJson<Record<string, unknown>>("/api/v1/cbom/diff", {
      method: "POST",
      body: JSON.stringify({ base_snapshot_id, target_snapshot_id }),
    }),
  getPolicyTemplates: () =>
    requestJson<{ templates: Array<Record<string, unknown>> }>("/api/v1/policies/templates"),
  getPoliciesV2: () =>
    requestJson<{ count: number; policies: Array<Record<string, unknown>> }>("/api/v1/policies"),
  createPolicyV2: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/policies", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updatePolicyV2: (policyId: string, payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>(`/api/v1/policies/${policyId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  evaluatePolicyV2: (policyId: string) =>
    requestJson<Record<string, unknown>>(`/api/v1/policies/${policyId}/evaluate`, { method: "POST" }),
  getPolicyEvaluationsV2: () =>
    requestJson<{ count: number; evaluations: Array<Record<string, unknown>> }>("/api/v1/policies/evaluations"),
  simulateWhatIfPolicy: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/policies/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getPolicySimulations: () =>
    requestJson<{ count: number; simulations: Array<Record<string, unknown>> }>("/api/v1/policies/simulations"),
  simulateCryptoThreat: (payload: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/v1/protocol/threat-simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  runPqcConformanceCheck: (algorithms?: string[]) =>
    requestJson<Record<string, unknown>>("/api/v1/protocol/conformance-check", {
      method: "POST",
      body: JSON.stringify({ algorithms: algorithms || null }),
    }),
};
