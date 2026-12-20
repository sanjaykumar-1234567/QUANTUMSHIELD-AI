"""SQLite database connection management and safe Phase 1 -> Phase 2 schema migrations."""

from collections.abc import Generator
from pathlib import Path
import sqlite3

from app.core.config import get_settings

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS bench_runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    repetitions INTEGER NOT NULL,
    warmup_iterations INTEGER NOT NULL DEFAULT 1,
    data_origin TEXT NOT NULL DEFAULT 'measured',
    liboqs_version TEXT,
    environment_json TEXT NOT NULL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS bench_measurements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES bench_runs(run_id) ON DELETE CASCADE,
    algorithm TEXT NOT NULL,
    primitive_type TEXT NOT NULL,
    quantum_status TEXT NOT NULL,
    operation TEXT NOT NULL,
    supported INTEGER NOT NULL,
    limitation_reason TEXT,
    mean_ms REAL,
    median_ms REAL,
    std_ms REAL,
    min_ms REAL,
    max_ms REAL,
    ops_per_sec REAL,
    peak_memory_kb REAL,
    process_rss_kb REAL,
    verified INTEGER,
    public_key_bytes INTEGER,
    private_key_bytes INTEGER,
    signature_bytes INTEGER,
    ciphertext_bytes INTEGER
);

CREATE TABLE IF NOT EXISTS discovery_scans (
    scan_id TEXT PRIMARY KEY,
    target_path TEXT NOT NULL,
    started_at TEXT NOT NULL,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    files_skipped INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    secrets_redacted_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS crypto_assets (
    asset_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES discovery_scans(scan_id) ON DELETE CASCADE,
    relative_path TEXT NOT NULL,
    line_number INTEGER,
    category TEXT NOT NULL,
    detected_algorithm TEXT NOT NULL,
    severity TEXT NOT NULL,
    redacted_snippet TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificate_sources (
    source_id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL,
    target TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    record_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS certificates (
    cert_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES certificate_sources(source_id) ON DELETE CASCADE,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    serial_number TEXT NOT NULL,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    signature_algorithm TEXT NOT NULL,
    public_key_algorithm TEXT NOT NULL,
    public_key_bits INTEGER,
    key_usage_json TEXT NOT NULL,
    ext_key_usage_json TEXT NOT NULL,
    san_json TEXT NOT NULL,
    is_self_signed INTEGER NOT NULL,
    is_expired INTEGER NOT NULL,
    days_until_expiry INTEGER NOT NULL,
    warnings_json TEXT NOT NULL,
    sha256_fingerprint TEXT NOT NULL,
    collected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS graph_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    node_count INTEGER NOT NULL,
    edge_count INTEGER NOT NULL,
    metrics_json TEXT NOT NULL,
    graph_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS software_dependencies (
    dep_id TEXT PRIMARY KEY,
    scan_source TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package_name TEXT NOT NULL,
    version TEXT,
    manifest_path TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerability_findings (
    finding_id TEXT PRIMARY KEY,
    dep_id TEXT NOT NULL REFERENCES software_dependencies(dep_id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    vuln_id TEXT NOT NULL,
    summary TEXT NOT NULL,
    severity TEXT,
    affected_versions TEXT,
    fixed_versions TEXT,
    references_json TEXT NOT NULL,
    queried_at TEXT NOT NULL,
    scan_status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_experiments (
    experiment_id TEXT PRIMARY KEY,
    task_name TEXT NOT NULL,
    model_family TEXT NOT NULL,
    dataset_source TEXT NOT NULL,
    random_seed INTEGER NOT NULL,
    train_size INTEGER NOT NULL,
    test_size INTEGER NOT NULL,
    metrics_json TEXT NOT NULL,
    feature_importance_json TEXT NOT NULL,
    shap_summary_json TEXT,
    limitations TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_models (
    model_id TEXT PRIMARY KEY,
    model_name TEXT NOT NULL,
    model_family TEXT NOT NULL,
    task_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    training_status TEXT NOT NULL DEFAULT 'trained',
    dataset_provenance TEXT NOT NULL,
    feature_schema_version TEXT NOT NULL,
    feature_names_json TEXT NOT NULL,
    metrics_json TEXT NOT NULL,
    artifact_path TEXT NOT NULL,
    metadata_path TEXT NOT NULL,
    manifest_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_predictions (
    prediction_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL REFERENCES ai_experiments(experiment_id) ON DELETE CASCADE,
    model_id TEXT,
    model_version INTEGER,
    execution_ms REAL,
    target_entity TEXT NOT NULL,
    predicted_value TEXT NOT NULL,
    confidence REAL,
    explanation_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dataset_manifests (
    dataset_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    domain TEXT NOT NULL,
    source_url TEXT NOT NULL,
    license TEXT NOT NULL,
    file_format TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    record_count INTEGER NOT NULL,
    validated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protocol_experiments (
    experiment_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    kdf_label TEXT NOT NULL,
    shared_secret_verified INTEGER NOT NULL,
    tamper_rejected INTEGER NOT NULL,
    public_key_bytes INTEGER NOT NULL,
    ciphertext_bytes INTEGER NOT NULL,
    handshake_total_bytes INTEGER NOT NULL,
    crypto_latency_ms REAL NOT NULL,
    simulated_rtt_ms REAL NOT NULL,
    simulated_total_ms REAL NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integrity_artifacts (
    artifact_id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    sha256_hex TEXT NOT NULL,
    sha3_256_hex TEXT NOT NULL,
    signature_algorithm TEXT NOT NULL,
    public_key_hex TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    verified INTEGER NOT NULL,
    tamper_tested INTEGER NOT NULL,
    merkle_root_hex TEXT,
    merkle_proof_json TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS migration_scenarios (
    scenario_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    strategy TEXT NOT NULL,
    asset_count INTEGER NOT NULL,
    avg_priority_score REAL NOT NULL,
    estimated_effort_days REAL NOT NULL,
    residual_risk_score REAL NOT NULL,
    roadmap_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS side_channel_datasets (
    dataset_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source_path TEXT NOT NULL,
    format TEXT NOT NULL,
    trace_count INTEGER NOT NULL,
    trace_length INTEGER NOT NULL,
    provenance TEXT NOT NULL,
    license TEXT NOT NULL,
    status TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS side_channel_experiments (
    experiment_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL REFERENCES side_channel_datasets(dataset_id) ON DELETE CASCADE,
    method TEXT NOT NULL,
    train_size INTEGER NOT NULL,
    val_size INTEGER NOT NULL,
    metrics_json TEXT NOT NULL,
    leakage_summary_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS decision_recommendations (
    recommendation_id TEXT PRIMARY KEY,
    operation_category TEXT NOT NULL,
    preference TEXT NOT NULL,
    constraints_json TEXT NOT NULL,
    recommended_algorithm TEXT,
    evidence_level TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS decision_optimizations (
    optimization_id TEXT PRIMARY KEY,
    operation_category TEXT NOT NULL,
    weights_json TEXT NOT NULL,
    pareto_count INTEGER NOT NULL,
    candidate_count INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agility_assessments (
    assessment_id TEXT PRIMARY KEY,
    inventory_coverage INTEGER NOT NULL,
    readiness_score REAL,
    confidence_level TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enterprise_assets (
    asset_id TEXT PRIMARY KEY,
    asset_name TEXT NOT NULL,
    asset_category TEXT NOT NULL,
    discovery_source TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    algorithm_family TEXT NOT NULL,
    key_size INTEGER,
    associated_app TEXT,
    cert_validity_days INTEGER,
    is_expired INTEGER NOT NULL DEFAULT 0,
    evidence_provenance TEXT NOT NULL,
    assessment_status TEXT NOT NULL,
    scan_id TEXT,
    redacted_snippet TEXT,
    discovered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enterprise_scan_history (
    scan_id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL,
    target_label TEXT NOT NULL,
    asset_count INTEGER NOT NULL,
    new_assets_count INTEGER NOT NULL,
    removed_assets_count INTEGER NOT NULL,
    changed_algorithms_count INTEGER NOT NULL,
    summary_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exposure_assessments (
    exposure_id TEXT PRIMARY KEY,
    asset_count INTEGER NOT NULL,
    avg_exposure_score REAL,
    confidence_level TEXT NOT NULL,
    evidence_coverage REAL NOT NULL,
    factors_json TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS crypto_policies (
    policy_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    environment TEXT NOT NULL,
    rules_json TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_evaluations (
    eval_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL REFERENCES crypto_policies(policy_id) ON DELETE CASCADE,
    policy_name TEXT NOT NULL,
    total_evaluated INTEGER NOT NULL,
    violation_count INTEGER NOT NULL,
    compliance_ratio REAL,
    violations_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS digital_twin_scenarios (
    scenario_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    strategy TEXT NOT NULL,
    kex_algorithm TEXT NOT NULL,
    sig_algorithm TEXT NOT NULL,
    config_json TEXT NOT NULL,
    impact_json TEXT NOT NULL,
    graph_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cbom_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    version_tag TEXT NOT NULL,
    source TEXT NOT NULL,
    bom_format TEXT NOT NULL,
    component_count INTEGER NOT NULL,
    summary_json TEXT NOT NULL,
    bom_json TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_simulations (
    sim_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    base_policy_id TEXT,
    proposed_rules_json TEXT NOT NULL,
    comparison_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protocol_benchmarks (
    bench_id TEXT PRIMARY KEY,
    algorithm TEXT NOT NULL,
    operation TEXT NOT NULL,
    repetitions INTEGER NOT NULL,
    warmup INTEGER NOT NULL,
    median_ms REAL,
    mean_ms REAL,
    std_ms REAL,
    p95_ms REAL,
    p99_ms REAL,
    ops_per_sec REAL,
    peak_memory_kb REAL,
    public_key_bytes INTEGER,
    ciphertext_bytes INTEGER,
    signature_bytes INTEGER,
    verified INTEGER,
    supported INTEGER NOT NULL DEFAULT 1,
    environment_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protocol_simulations (
    sim_id TEXT PRIMARY KEY,
    algorithm TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    payload_bytes INTEGER NOT NULL,
    wire_bytes INTEGER NOT NULL,
    packet_count INTEGER NOT NULL,
    fragmentation_count INTEGER NOT NULL,
    crypto_latency_ms REAL NOT NULL,
    simulated_total_ms REAL NOT NULL,
    params_json TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protocol_compatibility (
    compat_id TEXT PRIMARY KEY,
    algorithm TEXT NOT NULL,
    mtu_bytes INTEGER NOT NULL,
    cert_algorithm TEXT NOT NULL,
    status TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protocol_recommendations (
    rec_id TEXT PRIMARY KEY,
    recommended_algorithm TEXT,
    weights_json TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enterprise_protocol_links (
    link_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    protocol_ref_id TEXT NOT NULL,
    ref_type TEXT NOT NULL,
    notes TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signsentry_envelopes (
    envelope_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    artifact_size INTEGER NOT NULL,
    artifact_digest TEXT NOT NULL,
    hash_algorithm TEXT NOT NULL,
    signature_algorithm TEXT NOT NULL,
    public_key_hex TEXT NOT NULL,
    public_key_fingerprint TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    verified INTEGER NOT NULL,
    provenance TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signsentry_batches (
    batch_id TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    total_artifacts INTEGER NOT NULL,
    valid_count INTEGER NOT NULL,
    invalid_count INTEGER NOT NULL,
    missing_count INTEGER NOT NULL,
    unsupported_count INTEGER NOT NULL,
    failed_count INTEGER NOT NULL,
    processing_ms REAL NOT NULL,
    results_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signsentry_merkle_trees (
    tree_id TEXT PRIMARY KEY,
    hash_algorithm TEXT NOT NULL,
    leaf_count INTEGER NOT NULL,
    depth INTEGER NOT NULL,
    root_hex TEXT NOT NULL,
    leaves_json TEXT NOT NULL,
    build_ms REAL NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signsentry_transparency_log (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT UNIQUE NOT NULL,
    artifact_digest TEXT NOT NULL,
    envelope_digest TEXT NOT NULL,
    public_key_fingerprint TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    merkle_root_ref TEXT,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signsentry_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    log_length INTEGER NOT NULL,
    tip_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signsentry_benchmarks (
    bench_id TEXT PRIMARY KEY,
    algorithm TEXT NOT NULL,
    operation TEXT NOT NULL,
    repetitions INTEGER NOT NULL,
    warmup INTEGER NOT NULL,
    median_ms REAL,
    mean_ms REAL,
    std_ms REAL,
    p95_ms REAL,
    p99_ms REAL,
    ops_per_sec REAL,
    peak_memory_kb REAL,
    public_key_bytes INTEGER,
    signature_bytes INTEGER,
    verified INTEGER,
    supported INTEGER NOT NULL DEFAULT 1,
    environment_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signsentry_enterprise_links (
    link_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    notes TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS leaklab_preprocessing_configs (
    config_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    config_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS leaklab_statistical_analyses (
    analysis_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL REFERENCES side_channel_datasets(dataset_id) ON DELETE CASCADE,
    method TEXT NOT NULL,
    threshold REAL,
    max_score REAL,
    leakage_points_count INTEGER NOT NULL,
    sample_count INTEGER NOT NULL,
    summary_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS leaklab_training_jobs (
    job_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL REFERENCES side_channel_datasets(dataset_id) ON DELETE CASCADE,
    model_family TEXT NOT NULL,
    status TEXT NOT NULL,
    progress REAL NOT NULL DEFAULT 0.0,
    error_message TEXT,
    experiment_id TEXT,
    model_id TEXT,
    result_json TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS leaklab_assessments (
    assessment_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL REFERENCES side_channel_datasets(dataset_id) ON DELETE CASCADE,
    enterprise_asset_id TEXT,
    findings_json TEXT NOT NULL,
    remediations_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_projects (
    project_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    objective TEXT NOT NULL,
    domain TEXT NOT NULL,
    hypothesis TEXT,
    research_questions_json TEXT NOT NULL,
    methodology TEXT,
    conclusions_authored TEXT,
    limitations TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_project_links (
    link_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES research_projects(project_id) ON DELETE CASCADE,
    experiment_id TEXT NOT NULL,
    module TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_config_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL,
    module TEXT NOT NULL,
    config_json TEXT NOT NULL,
    env_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_reproducibility_runs (
    repro_id TEXT PRIMARY KEY,
    source_experiment_id TEXT NOT NULL,
    rerun_experiment_id TEXT,
    module TEXT NOT NULL,
    repro_status TEXT NOT NULL,
    checksum_verified INTEGER,
    comparison_notes TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_workflows (
    workflow_id TEXT PRIMARY KEY,
    workflow_type TEXT NOT NULL,
    project_id TEXT,
    status TEXT NOT NULL,
    steps_json TEXT NOT NULL,
    error_message TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS research_comparisons (
    comparison_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    module_scope TEXT NOT NULL,
    compatible INTEGER NOT NULL,
    incompatibility_reasons_json TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_evidence_assessments (
    assessment_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL,
    module TEXT NOT NULL,
    completeness_ratio REAL NOT NULL,
    warnings_json TEXT NOT NULL,
    missing_json TEXT NOT NULL,
    reproducibility_status TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_reports (
    report_id TEXT PRIMARY KEY,
    project_id TEXT,
    title TEXT NOT NULL,
    report_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

MIGRATIONS: list[tuple[str, str, str]] = [
    ("bench_runs", "warmup_iterations", "INTEGER NOT NULL DEFAULT 1"),
    ("bench_runs", "data_origin", "TEXT NOT NULL DEFAULT 'measured'"),
    ("bench_runs", "liboqs_version", "TEXT"),
    ("bench_measurements", "ops_per_sec", "REAL"),
    ("bench_measurements", "process_rss_kb", "REAL"),
    ("bench_measurements", "verified", "INTEGER"),
    ("ai_predictions", "model_id", "TEXT"),
    ("ai_predictions", "model_version", "INTEGER"),
    ("ai_predictions", "execution_ms", "REAL"),
    ("crypto_policies", "version", "INTEGER NOT NULL DEFAULT 1"),
    ("crypto_policies", "updated_at", "TEXT"),
]


def _sqlite_path() -> str:
    url = get_settings().database_url
    if url.startswith("sqlite:///"):
        raw = url.removeprefix("sqlite:///")
        Path(raw).parent.mkdir(parents=True, exist_ok=True)
        return raw
    return "quantumshield.db"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(_sqlite_path(), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _apply_column_migrations(conn: sqlite3.Connection) -> None:
    for table, column, definition in MIGRATIONS:
        cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db() -> None:
    """Create all SQLite tables and apply non-destructive Phase 2 column migrations."""
    conn = get_connection()
    try:
        conn.executescript(SCHEMA_SQL)
        _apply_column_migrations(conn)
        conn.commit()
    finally:
        conn.close()


def get_db() -> Generator[sqlite3.Connection, None, None]:
    """FastAPI dependency yielding a SQLite connection."""
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()
