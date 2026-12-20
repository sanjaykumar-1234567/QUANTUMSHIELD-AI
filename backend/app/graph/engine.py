"""NetworkX-based Cryptographic Trust & Dependency Graph Intelligence Engine."""

from datetime import datetime, timezone
import json
import sqlite3
import uuid

import networkx as nx


def build_trust_graph(db: sqlite3.Connection) -> dict[str, object]:
    """Construct a directed trust & dependency graph from persisted SQLite records.

    Every edge carries an explicit `provenance` field ('recorded' or 'inferred:<rule>').
    """
    G = nx.DiGraph()

    def _add_node(node_id: str, category: str, label: str, **attrs):
        if node_id not in G:
            G.add_node(node_id, id=node_id, category=category, label=label, **attrs)

    def _add_edge(src: str, dst: str, relation: str, provenance: str):
        G.add_edge(src, dst, source=src, target=dst, relation=relation, provenance=provenance)

    # 1. Certificates & Certificate Authorities
    cert_rows = db.execute("SELECT * FROM certificates").fetchall()
    expiring_certs: list[dict[str, object]] = []
    classical_exposure = 0

    for c in cert_rows:
        cert_node = f"cert:{c['cert_id']}"
        ca_node = f"ca:{c['issuer']}"
        alg_node = f"alg:{c['public_key_algorithm']}"

        _add_node(
            cert_node,
            "certificate",
            c["subject"],
            days_until_expiry=c["days_until_expiry"],
            is_expired=bool(c["is_expired"]),
            is_self_signed=bool(c["is_self_signed"]),
        )
        _add_node(ca_node, "ca", c["issuer"])
        _add_node(alg_node, "algorithm", c["public_key_algorithm"], bits=c["public_key_bits"])

        _add_edge(cert_node, ca_node, "ISSUED_BY", "recorded:x509_issuer")
        _add_edge(cert_node, alg_node, "USES_ALGORITHM", "recorded:x509_spki")

        if any(k in c["public_key_algorithm"] for k in ("RSA", "ECDSA", "Ed25519", "Ed448", "DSA")):
            classical_exposure += 1

        if bool(c["is_expired"]) or int(c["days_until_expiry"]) <= 30:
            expiring_certs.append(
                {
                    "cert_id": c["cert_id"],
                    "subject": c["subject"],
                    "days_until_expiry": c["days_until_expiry"],
                    "is_expired": bool(c["is_expired"]),
                }
            )

        for san in json.loads(c["san_json"] or "[]"):
            dom_node = f"domain:{san}"
            _add_node(dom_node, "domain", san)
            _add_edge(dom_node, cert_node, "PRESENTS_CERTIFICATE", "recorded:x509_san")

    # 2. Discovered Crypto Assets (Applications / Files -> Algorithms)
    asset_rows = db.execute("SELECT * FROM crypto_assets").fetchall()
    for a in asset_rows:
        app_node = f"app:{a['relative_path']}"
        alg_node = f"alg:{a['detected_algorithm']}"
        _add_node(app_node, "application", a["relative_path"], severity=a["severity"])
        _add_node(alg_node, "algorithm", a["detected_algorithm"])
        _add_edge(app_node, alg_node, "USES_ALGORITHM", f"recorded:discovery:{a['category']}")
        if a["detected_algorithm"] in {"RSA", "ECC/ECDSA", "X25519"}:
            classical_exposure += 1

    # 3b. Enterprise Assets (Imported / Synchronized Inventory)
    ent_rows = db.execute("SELECT * FROM enterprise_assets").fetchall()
    for e in ent_rows:
        if e["asset_category"] in {"certificate", "dependency"}:
            continue
        app_node = f"app:{e['associated_app'] or e['asset_name']}"
        alg_node = f"alg:{e['algorithm']}"
        _add_node(app_node, "application", e["associated_app"] or e["asset_name"], source=e["discovery_source"])
        _add_node(alg_node, "algorithm", e["algorithm"], family=e["algorithm_family"], bits=e["key_size"])
        _add_edge(app_node, alg_node, "USES_ALGORITHM", e["evidence_provenance"])

    # 4. Software Dependencies & Vulnerabilities
    dep_rows = db.execute("SELECT * FROM software_dependencies").fetchall()
    for d in dep_rows:
        manifest_node = f"app:{d['manifest_path']}"
        dep_node = f"dep:{d['ecosystem']}:{d['package_name']}"
        _add_node(manifest_node, "application", d["manifest_path"])
        _add_node(dep_node, "dependency", f"{d['package_name']}@{d['version'] or '*'}", ecosystem=d["ecosystem"])
        _add_edge(manifest_node, dep_node, "DEPENDS_ON", "recorded:manifest")

    vuln_rows = db.execute("SELECT * FROM vulnerability_findings").fetchall()
    for v in vuln_rows:
        dep_row = db.execute(
            "SELECT ecosystem, package_name FROM software_dependencies WHERE dep_id = ?",
            (v["dep_id"],),
        ).fetchone()
        if dep_row:
            dep_node = f"dep:{dep_row['ecosystem']}:{dep_row['package_name']}"
            vuln_node = f"vuln:{v['vuln_id']}"
            _add_node(vuln_node, "vulnerability", v["vuln_id"], source=v["source"], severity=v["severity"])
            _add_edge(dep_node, vuln_node, "HAS_VULNERABILITY", f"recorded:{v['source']}")

    # Graph Metrics
    node_count = G.number_of_nodes()
    edge_count = G.number_of_edges()
    components = nx.number_weakly_connected_components(G) if node_count > 0 else 0
    deg_cent = nx.degree_centrality(G) if node_count > 1 else {}
    bet_cent = nx.betweenness_centrality(G) if node_count > 2 else {}
    in_deg = dict(G.in_degree())
    out_deg = dict(G.out_degree())

    # Dependency depth from root nodes (in_degree == 0)
    roots = [n for n in G.nodes if in_deg.get(n, 0) == 0]
    depth_map: dict[str, int] = {n: 0 for n in G.nodes}
    for r in roots:
        for target, dist in nx.single_source_shortest_path_length(G, r).items():
            if dist > depth_map[target]:
                depth_map[target] = dist

    # Annotate each node with centrality, depth, exposure & recommended action
    for nid in G.nodes:
        attrs = G.nodes[nid]
        cat = attrs.get("category", "unknown")
        lbl = str(attrs.get("label", nid))
        up = lbl.upper()
        if cat == "algorithm":
            if any(k in up for k in ("ML-KEM", "ML-DSA", "SLH-DSA")):
                q_exp, action = "pqc_capable", "Retain NIST PQC standard."
            elif any(k in up for k in ("RSA", "ECDSA", "ECC", "X25519", "ED25519")):
                q_exp, action = "quantum_vulnerable", "Plan migration to ML-KEM / ML-DSA."
            elif any(k in up for k in ("WEAK", "MD5", "SHA-1", "DES", "RC4", "LEGACY")):
                q_exp, action = "classical_deprecated", "Remediate deprecated primitive immediately."
            elif "AES" in up:
                q_exp, action = "symmetric_grover", "Verify AES-256-GCM for Grover margin."
            else:
                q_exp, action = "unknown", "Review cryptographic usage."
        elif cat == "certificate":
            q_exp = "expired_or_expiring" if attrs.get("is_expired") or int(attrs.get("days_until_expiry") or 999) <= 30 else "classical_cert"
            action = "Renew and prepare PQC/hybrid certificate transition."
        elif cat == "vulnerability":
            q_exp, action = "supply_chain_risk", "Upgrade dependency to patched version."
        else:
            q_exp, action = "contextual", "Inspect connected cryptographic dependencies."

        attrs["in_degree"] = in_deg.get(nid, 0)
        attrs["out_degree"] = out_deg.get(nid, 0)
        attrs["degree_centrality"] = round(deg_cent.get(nid, 0.0), 4)
        attrs["betweenness_centrality"] = round(bet_cent.get(nid, 0.0), 4)
        attrs["dependency_depth"] = depth_map.get(nid, 0)
        attrs["quantum_exposure"] = q_exp
        attrs["recommended_action"] = action

    high_impact = sorted(
        [
            {
                "node_id": nid,
                "label": G.nodes[nid].get("label", nid),
                "category": G.nodes[nid].get("category", "unknown"),
                "in_degree": in_deg.get(nid, 0),
                "degree_centrality": round(deg_cent.get(nid, 0.0), 4),
                "betweenness_centrality": round(bet_cent.get(nid, 0.0), 4),
                "dependency_depth": depth_map.get(nid, 0),
                "quantum_exposure": G.nodes[nid].get("quantum_exposure", "unknown"),
            }
            for nid in G.nodes
            if in_deg.get(nid, 0) > 0
        ],
        key=lambda x: (x["in_degree"], x["degree_centrality"]),
        reverse=True,
    )[:15]

    bottlenecks = [
        item for item in high_impact if item["category"] in {"algorithm", "ca", "dependency"} and item["in_degree"] >= 2
    ]
    spof_nodes = [
        item for item in high_impact if item["betweenness_centrality"] > 0 or item["in_degree"] >= 3
    ]

    metrics = {
        "node_count": node_count,
        "edge_count": edge_count,
        "connected_components": components,
        "max_dependency_depth": max(depth_map.values(), default=0),
        "classical_exposure_count": classical_exposure,
        "expiring_cert_count": len(expiring_certs),
        "expiring_certs": expiring_certs,
        "high_impact_nodes": high_impact,
        "migration_bottlenecks": bottlenecks,
        "single_points_of_failure": spof_nodes,
    }

    graph_payload = {
        "nodes": [dict(G.nodes[n]) for n in G.nodes],
        "edges": [dict(G.edges[e]) for e in G.edges],
    }

    snapshot_id = str(uuid.uuid4())
    db.execute(
        """
        INSERT INTO graph_snapshots (snapshot_id, created_at, node_count, edge_count, metrics_json, graph_json)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            snapshot_id,
            datetime.now(timezone.utc).isoformat(),
            node_count,
            edge_count,
            json.dumps(metrics),
            json.dumps(graph_payload),
        ),
    )
    db.commit()

    return {
        "snapshot_id": snapshot_id,
        "metrics": metrics,
        "graph": graph_payload,
    }
