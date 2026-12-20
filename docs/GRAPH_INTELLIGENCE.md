# Graph Intelligence — QUANTUMSHIELD AI

## 1. NetworkX Trust & Dependency Graph (`backend/app/graph/engine.py`)
Constructs a directed graph (`nx.DiGraph`) strictly from persisted SQLite tables (`certificates`, `crypto_assets`, `software_dependencies`, `vulnerability_findings`).

### Node Categories
- `application` (discovered files / manifests)
- `domain` (X.509 SANs)
- `certificate` (parsed X.509 certificates)
- `ca` (certificate issuers)
- `algorithm` (detected classical/PQC algorithms)
- `dependency` (parsed PyPI/npm packages)
- `vulnerability` (OSV CVEs & OpenSSF `MAL-*` records)

### Edge Provenance
Every edge carries an explicit `provenance` attribute (e.g., `recorded:x509_issuer`, `recorded:x509_spki`, `recorded:discovery:algorithm_ref`, `recorded:manifest`, `recorded:osv`, `recorded:openssf_malicious`). No relationships are fabricated.

### Computed Metrics
- `node_count`, `edge_count`, `connected_components`
- `degree_centrality`, `betweenness_centrality`
- `high_impact_nodes` (ranked by `in_degree` and centrality)
- `migration_bottlenecks` (`algorithm`, `ca`, or `dependency` nodes with `in_degree >= 2`)
- `expiring_cert_count` & `classical_exposure_count`
