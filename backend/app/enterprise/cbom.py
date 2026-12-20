"""Cryptographic Bill of Materials (CBOM) generator, CycloneDX-compatible validator, and snapshot diff engine."""

from datetime import datetime, timezone
import hashlib
import json
import sqlite3
from typing import Any
import uuid


def _classify_crypto(alg: str | None) -> str:
    if not alg:
        return "unknown"
    u = alg.upper()
    if "HYBRID" in u or ("X25519" in u and "ML-KEM" in u):
        return "hybrid"
    if any(p in u for p in ("ML-KEM", "ML-DSA", "SLH-DSA")):
        return "post-quantum"
    if "AES" in u or "SHA-256" in u or "SHA3" in u:
        return "symmetric-or-hash"
    if any(c in u for c in ("RSA", "ECDSA", "ECC", "X25519", "DSA", "SHA-1", "MD5")):
        return "classical-quantum-vulnerable"
    return "other"


def validate_cbom_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Validate a CycloneDX-compatible CBOM JSON payload against required structural fields."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return {"valid": False, "errors": ["CBOM payload must be a JSON object."]}

    for req_key in ("bomFormat", "specVersion", "version", "components"):
        if req_key not in doc:
            errors.append(f"Missing required field '{req_key}'.")

    if doc.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be 'CycloneDX'.")
    if not isinstance(doc.get("components"), list):
        errors.append("'components' must be a list.")
    else:
        for i, comp in enumerate(doc["components"][:500]):
            if not isinstance(comp, dict) or not comp.get("name") or not comp.get("type"):
                errors.append(f"Component[{i}] missing required 'name' or 'type'.")
            elif comp.get("type") == "cryptographic-asset":
                cp = comp.get("cryptoProperties")
                if not isinstance(cp, dict) or not cp.get("assetType"):
                    errors.append(f"Cryptographic component[{i}] missing 'cryptoProperties.assetType'.")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "component_count": len(doc.get("components", [])) if isinstance(doc.get("components"), list) else 0,
        "spec_version": doc.get("specVersion"),
    }


def _compute_cbom_summary(components: list[dict[str, Any]]) -> dict[str, Any]:
    algo_dist: dict[str, int] = {}
    lib_dist: dict[str, int] = {}
    class_dist: dict[str, int] = {}
    vuln_count = 0
    for c in components:
        cp = c.get("cryptoProperties") or {}
        alg = cp.get("algorithmProperties", {}).get("primitive") or c.get("name") or "unknown"
        qcls = cp.get("quantumClassification") or _classify_crypto(alg)
        algo_dist[alg] = algo_dist.get(alg, 0) + 1
        class_dist[qcls] = class_dist.get(qcls, 0) + 1
        lib = cp.get("library") or c.get("group") or "unspecified"
        lib_dist[lib] = lib_dist.get(lib, 0) + 1
        if c.get("vulnerabilities"):
            vuln_count += 1
    return {
        "component_count": len(components),
        "algorithm_distribution": algo_dist,
        "library_distribution": lib_dist,
        "quantum_classification": class_dist,
        "vulnerable_components": vuln_count,
    }


def generate_cbom_snapshot(db: sqlite3.Connection, *, version_tag: str = "1.0.0", source: str = "enterprise_inventory") -> dict[str, Any]:
    """Generate a CycloneDX-1.6-compatible CBOM snapshot from existing assets, certs, deps, and vulns."""
    assets = [dict(r) for r in db.execute("SELECT * FROM enterprise_assets ORDER BY discovered_at DESC LIMIT 300").fetchall()]
    certs = [dict(r) for r in db.execute("SELECT * FROM certificates ORDER BY collected_at DESC LIMIT 150").fetchall()]
    deps = [dict(r) for r in db.execute("SELECT * FROM software_dependencies ORDER BY created_at DESC LIMIT 200").fetchall()]
    vulns = [dict(r) for r in db.execute("SELECT * FROM vulnerability_findings ORDER BY queried_at DESC LIMIT 300").fetchall()]

    vuln_by_pkg: dict[str, list[dict[str, Any]]] = {}
    for v in vulns:
        pkg = (v.get("package_name") or "").lower()
        vuln_by_pkg.setdefault(pkg, []).append({
            "id": v.get("vuln_id") or v.get("finding_id"),
            "severity": v.get("severity"),
            "source": v.get("source"),
            "summary": v.get("summary"),
        })

    components: list[dict[str, Any]] = []
    for a in assets:
        alg = a.get("algorithm") or "Unknown"
        components.append({
            "bom-ref": f"asset:{a['asset_id']}",
            "type": "cryptographic-asset",
            "name": a.get("asset_name") or a["asset_id"],
            "group": a.get("associated_app") or "enterprise",
            "evidence": {"identity": [{"field": "discovery_source", "confidence": 0.9 if a.get("evidence_provenance") == "observed" else 0.6}]},
            "cryptoProperties": {
                "assetType": a.get("asset_category") or "algorithm",
                "algorithmProperties": {
                    "primitive": alg,
                    "parameterSetIdentifier": str(a.get("key_size") or "unspecified"),
                },
                "quantumClassification": _classify_crypto(alg),
                "library": a.get("discovery_source") or "unspecified",
                "migrationStatus": "required" if _classify_crypto(alg) == "classical-quantum-vulnerable" else "ready_or_exempt",
            },
        })

    for c in certs:
        alg = c.get("public_key_algorithm") or c.get("signature_algorithm") or "X.509"
        components.append({
            "bom-ref": f"cert:{c['cert_id']}",
            "type": "cryptographic-asset",
            "name": c.get("subject") or c["cert_id"],
            "group": c.get("issuer") or "pki",
            "cryptoProperties": {
                "assetType": "certificate",
                "algorithmProperties": {
                    "primitive": alg,
                    "parameterSetIdentifier": str(c.get("public_key_size") or "unspecified"),
                },
                "certificateProperties": {
                    "subjectName": c.get("subject"),
                    "issuerName": c.get("issuer"),
                    "notValidAfter": c.get("not_after"),
                    "signatureAlgorithmRef": c.get("signature_algorithm"),
                },
                "quantumClassification": _classify_crypto(alg),
                "library": "X.509/PKI",
                "migrationStatus": "expired" if c.get("is_expired") else ("required" if _classify_crypto(alg) == "classical-quantum-vulnerable" else "ready"),
            },
        })

    for d in deps:
        pkg_name = d.get("package_name") or "unknown"
        pkg_vulns = vuln_by_pkg.get(pkg_name.lower(), [])
        components.append({
            "bom-ref": f"dep:{d['dep_id']}",
            "type": "library",
            "name": pkg_name,
            "version": d.get("package_version") or "unspecified",
            "group": d.get("ecosystem") or "software",
            "vulnerabilities": pkg_vulns[:10],
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "algorithmProperties": {"primitive": "dependency-library", "parameterSetIdentifier": d.get("package_version") or "unspecified"},
                "quantumClassification": "dependency",
                "library": pkg_name,
            },
        })

    now_iso = datetime.now(timezone.utc).isoformat()
    sid = str(uuid.uuid4())
    bom_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{sid}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "tools": [{"vendor": "QUANTUMSHIELD AI", "name": "CBOM Generator", "version": "5.16"}],
            "properties": [
                {"name": "quantumshield:versionTag", "value": version_tag},
                {"name": "quantumshield:source", "value": source},
            ],
        },
        "components": components,
    }
    validation = validate_cbom_document(bom_doc)
    if not validation["valid"]:
        raise ValueError(f"Generated CBOM failed schema validation: {validation['errors']}")

    bom_raw = json.dumps(bom_doc, sort_keys=True)
    digest = hashlib.sha256(bom_raw.encode("utf-8")).hexdigest()
    summary = _compute_cbom_summary(components)

    db.execute(
        """
        INSERT INTO cbom_snapshots (
            snapshot_id, version_tag, source, bom_format, component_count, summary_json, bom_json, sha256, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (sid, version_tag, source, "CycloneDX-1.6-compatible", len(components), json.dumps(summary), bom_raw, digest, now_iso),
    )
    db.commit()
    return {"snapshot_id": sid, "version_tag": version_tag, "sha256": digest, "summary": summary, "validation": validation, "bom": bom_doc, "created_at": now_iso}


def import_cbom_snapshot(db: sqlite3.Connection, *, bom_doc: dict[str, Any], version_tag: str = "imported-1.0") -> dict[str, Any]:
    validation = validate_cbom_document(bom_doc)
    if not validation["valid"]:
        raise ValueError(f"CBOM validation failed: {validation['errors']}")

    sid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    components = bom_doc["components"]
    summary = _compute_cbom_summary(components)
    bom_raw = json.dumps(bom_doc, sort_keys=True)
    digest = hashlib.sha256(bom_raw.encode("utf-8")).hexdigest()

    db.execute(
        """
        INSERT INTO cbom_snapshots (
            snapshot_id, version_tag, source, bom_format, component_count, summary_json, bom_json, sha256, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (sid, version_tag, "external_import", "CycloneDX-1.6-compatible", len(components), json.dumps(summary), bom_raw, digest, now_iso),
    )
    db.commit()
    return {"snapshot_id": sid, "version_tag": version_tag, "sha256": digest, "summary": summary, "validation": validation, "created_at": now_iso}


def list_cbom_snapshots(db: sqlite3.Connection, limit: int = 25) -> dict[str, Any]:
    rows = db.execute("SELECT snapshot_id, version_tag, source, bom_format, component_count, summary_json, sha256, created_at FROM cbom_snapshots ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return {
        "count": len(rows),
        "snapshots": [{**dict(r), "summary": json.loads(r["summary_json"])} for r in rows],
    }


def get_cbom_snapshot(db: sqlite3.Connection, snapshot_id: str) -> dict[str, Any]:
    r = db.execute("SELECT * FROM cbom_snapshots WHERE snapshot_id = ?", (snapshot_id,)).fetchone()
    if r is None:
        raise ValueError(f"CBOM snapshot '{snapshot_id}' not found.")
    return {
        "snapshot_id": r["snapshot_id"],
        "version_tag": r["version_tag"],
        "source": r["source"],
        "bom_format": r["bom_format"],
        "component_count": r["component_count"],
        "summary": json.loads(r["summary_json"]),
        "bom": json.loads(r["bom_json"]),
        "sha256": r["sha256"],
        "created_at": r["created_at"],
    }


def diff_cbom_snapshots(db: sqlite3.Connection, base_id: str, target_id: str) -> dict[str, Any]:
    base = get_cbom_snapshot(db, base_id)
    target = get_cbom_snapshot(db, target_id)
    base_map = {c.get("bom-ref") or c.get("name"): c for c in base["bom"]["components"]}
    target_map = {c.get("bom-ref") or c.get("name"): c for c in target["bom"]["components"]}

    added = [target_map[k]["name"] for k in target_map if k not in base_map]
    removed = [base_map[k]["name"] for k in base_map if k not in target_map]
    changed = [
        target_map[k]["name"]
        for k in target_map
        if k in base_map and json.dumps(target_map[k], sort_keys=True) != json.dumps(base_map[k], sort_keys=True)
    ]
    return {
        "base_snapshot_id": base_id,
        "target_snapshot_id": target_id,
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "added": added[:50],
        "removed": removed[:50],
        "changed": changed[:50],
    }
