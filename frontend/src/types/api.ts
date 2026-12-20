export interface HealthResponse {
  status: string;
  app: string;
  version: string;
  database: string;
}

export interface SummaryResponse {
  assets_total: number;
  classical_assets: number;
  certificates_total: number;
  certificates_expiring_or_expired: number;
  vulnerabilities_osv: number;
  malicious_openssf: number;
  benchmark_runs: number;
  ai_experiments: number;
  protocol_experiments: number;
  migration_scenarios: number;
  integrity_artifacts: number;
  side_channel_datasets: number;
}

export interface PqcCapabilities {
  available: boolean;
  liboqs_version: string | null;
  error: string | null;
  ml_kem: string[];
  ml_dsa: string[];
  slh_dsa: string[];
}

export interface CryptoStandard {
  algorithm: string;
  family: string;
  primitive_type: string;
  standard_ref: string;
  quantum_status: "vulnerable" | "grover_reduced" | "quantum_safe";
  nist_category: number | null;
  public_key_bytes: number | null;
  private_key_bytes: number | null;
  signature_bytes: number | null;
  ciphertext_bytes: number | null;
  shared_secret_bytes: number | null;
  recommended_replacement: string;
}

export interface BenchmarkMeasurement {
  algorithm: string;
  primitive_type: string;
  quantum_status: string;
  operation: string;
  supported: boolean;
  limitation_reason: string | null;
  mean_ms: number | null;
  median_ms: number | null;
  std_ms: number | null;
  min_ms: number | null;
  max_ms: number | null;
  ops_per_sec: number | null;
  peak_memory_kb: number | null;
  process_rss_kb: number | null;
  verified: boolean | null;
  public_key_bytes: number | null;
  private_key_bytes: number | null;
  signature_bytes: number | null;
  ciphertext_bytes: number | null;
}

export interface BenchmarkRunResponse {
  run_id: string;
  created_at: string;
  repetitions: number;
  warmup_iterations: number;
  data_origin: string;
  liboqs_version: string | null;
  environment: Record<string, string>;
  measurements: BenchmarkMeasurement[];
}

export interface GraphNode {
  id: string;
  category: string;
  label: string;
  [key: string]: unknown;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
  provenance: string;
}

export interface GraphResponse {
  snapshot_id: string;
  metrics: {
    node_count: number;
    edge_count: number;
    connected_components: number;
    classical_exposure_count: number;
    expiring_cert_count: number;
    high_impact_nodes: Array<{
      node_id: string;
      label: string;
      category: string;
      in_degree: number;
      degree_centrality: number;
    }>;
    migration_bottlenecks: Array<{
      node_id: string;
      label: string;
      category: string;
      in_degree: number;
    }>;
  };
  graph: {
    nodes: GraphNode[];
    edges: GraphEdge[];
  };
}

export interface AiExperiment {
  experiment_id?: string;
  status: string;
  task_name: string;
  model_family?: string;
  dataset_source?: string;
  random_seed?: number;
  train_size?: number;
  test_size?: number;
  record_count?: number;
  required_minimum?: number;
  message?: string;
  metrics?: Record<string, number>;
  feature_importance?: Record<string, number>;
  shap_summary?: Record<string, number> | null;
  shap_mean_abs?: Record<string, number>;
  limitations?: string;
  created_at?: string;
}
