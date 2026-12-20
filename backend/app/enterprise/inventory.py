"""Enterprise Cryptographic Inventory & Continuous Change Monitoring.

Guarantees:
- Strictly read-only directory scanning via app.discovery.scanner.
- Rejects or redacts any private keys, passwords, tokens, or secrets.
- Clearly separates observed evidence from inferred properties.
"""

from datetime import datetime, timezone
import json
import re
import sqlite3
import uuid

from app.api.routers.assets import execute_and_persist_scan
from app.certificates.parser import parse_x509_bytes

PRIVATE_KEY_MARKERS = (
    "PRIVATE KEY-----",
    "OPENSSH PRIVATE KEY",
    "PuTTY-User-Key-File",
    "PGP PRIVATE KEY BLOCK",
)

SECRET_KEY_NAMES = {"private_key", "secret", "password", "passwd", "token", "api_key", "pem_key"}


def _classify_family(algo: str) -> str:
    up = (algo or "").upper()
    if "ML-KEM" in up or "KYBER" in up:
        return "ML-KEM"
    if "ML-DSA" in up or "DILITHIUM" in up:
        return "ML-DSA"
    if "SLH-DSA" in up or "SPHINCS" in up:
        return "SLH-DSA"
    if "RSA" in up:
        return "RSA"
    if "X25519" in up:
        return "X25519"
    if any(k in up for k in ("ECDSA", "ECC", "ECDH", "ED25519", "ED448", "SECP")):
        return "ECC"
    if "AES" in up:
        return "AES"
    if any(k in up for k in ("SHA3", "SHA-256", "SHA256", "SHA512", "SHA-512")):
        return "Hash"
    if any(k in up for k in ("MD5", "SHA-1", "SHA1", "DES", "3DES", "RC4", "WEAK")):
        return "Weak-Legacy"
    if "TLS" in up:
        return "TLS"
    return "Unknown"


def _extract_key_size(algo: str) -> int | None:
    m = re.search(r"(128|192|256|384|512|1024|2048|3072|4096)", algo or "")
    return int(m.group(1)) if m else None


def sync_inventory_from_existing_tables(db: sqlite3.Connection) -> int:
    """Sync observed crypto_assets, certificates, and software_dependencies into enterprise_assets."""
    now_iso = datetime.now(timezone.utc).isoformat()
    existing = {
        (r["asset_name"], r["algorithm"], r["discovery_source"])
        for r in db.execute(
            "SELECT asset_name, algorithm, discovery_source FROM enterprise_assets"
        ).fetchall()
    }
    inserted = 0

    for a in db.execute("SELECT * FROM crypto_assets").fetchall():
        algo = a["detected_algorithm"]
        if "Private-Key" in algo:
            continue
        key = (a["relative_path"], algo, f"scanner:{a['category']}")
        if key in existing:
            continue
        db.execute(
            """
            INSERT INTO enterprise_assets (
                asset_id, asset_name, asset_category, discovery_source, algorithm,
                algorithm_family, key_size, associated_app, cert_validity_days, is_expired,
                evidence_provenance, assessment_status, scan_id, redacted_snippet, discovered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                a["relative_path"],
                a["category"],
                f"scanner:{a['category']}",
                algo,
                _classify_family(algo),
                _extract_key_size(a["redacted_snippet"] or algo),
                a["relative_path"].split("/")[0] if "/" in a["relative_path"] else a["relative_path"],
                None,
                0,
                f"observed:scanner:{a['scan_id']}",
                "pending_review" if a["severity"] in {"high", "critical"} else "observed",
                a["scan_id"],
                a["redacted_snippet"],
                a["created_at"] or now_iso,
            ),
        )
        existing.add(key)
        inserted += 1

    for c in db.execute("SELECT * FROM certificates").fetchall():
        name = f"cert:{c['subject'][:80]}"
        algo = c["public_key_algorithm"]
        key = (name, algo, "x509_parser")
        if key in existing:
            continue
        db.execute(
            """
            INSERT INTO enterprise_assets (
                asset_id, asset_name, asset_category, discovery_source, algorithm,
                algorithm_family, key_size, associated_app, cert_validity_days, is_expired,
                evidence_provenance, assessment_status, scan_id, redacted_snippet, discovered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                name,
                "certificate",
                "x509_parser",
                algo,
                _classify_family(algo),
                c["public_key_bits"],
                c["subject"],
                int(c["days_until_expiry"]),
                int(c["is_expired"]),
                f"observed:x509:{c['sha256_fingerprint'][:16]}",
                "expired" if bool(c["is_expired"]) else "observed",
                c["source_id"],
                f"Issuer={c['issuer']} | SigAlg={c['signature_algorithm']}",
                c["collected_at"] or now_iso,
            ),
        )
        existing.add(key)
        inserted += 1

    for d in db.execute("SELECT * FROM software_dependencies").fetchall():
        name = f"{d['ecosystem']}:{d['package_name']}@{d['version'] or '*'}"
        key = (name, d["package_name"], "dependency_manifest")
        if key in existing:
            continue
        db.execute(
            """
            INSERT INTO enterprise_assets (
                asset_id, asset_name, asset_category, discovery_source, algorithm,
                algorithm_family, key_size, associated_app, cert_validity_days, is_expired,
                evidence_provenance, assessment_status, scan_id, redacted_snippet, discovered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                name,
                "dependency",
                "dependency_manifest",
                d["package_name"],
                "Library",
                None,
                d["manifest_path"],
                None,
                0,
                f"observed:manifest:{d['manifest_path']}",
                "observed",
                None,
                f"Ecosystem={d['ecosystem']}",
                d["created_at"] or now_iso,
            ),
        )
        existing.add(key)
        inserted += 1

    if inserted:
        db.commit()
    return inserted


def _record_scan_diff(
    db: sqlite3.Connection,
    *,
    scan_id: str,
    source_type: str,
    target_label: str,
) -> dict[str, object]:
    """Compare current enterprise_assets against the previous scan snapshot."""
    now_iso = datetime.now(timezone.utc).isoformat()
    current_rows = db.execute(
        "SELECT asset_name, algorithm, algorithm_family, is_expired, asset_category FROM enterprise_assets"
    ).fetchall()
    current_map: dict[str, dict[str, object]] = {
        r["asset_name"]: {
            "algorithm": r["algorithm"],
            "family": r["algorithm_family"],
            "is_expired": bool(r["is_expired"]),
            "category": r["asset_category"],
        }
        for r in current_rows
    }

    prev_row = db.execute(
        "SELECT summary_json FROM enterprise_scan_history ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    prev_map: dict[str, dict[str, object]] = {}
    if prev_row is not None:
        prev_summary = json.loads(prev_row["summary_json"] or "{}")
        prev_map = prev_summary.get("asset_snapshot", {})

    new_assets = sorted(set(current_map.keys()) - set(prev_map.keys()))
    removed_assets = sorted(set(prev_map.keys()) - set(current_map.keys()))
    changed_algorithms = [
        {
            "asset_name": name,
            "previous_algorithm": prev_map[name]["algorithm"],
            "current_algorithm": current_map[name]["algorithm"],
        }
        for name in sorted(set(current_map.keys()) & set(prev_map.keys()))
        if prev_map[name]["algorithm"] != current_map[name]["algorithm"]
    ]
    newly_expired = [
        name
        for name, info in current_map.items()
        if info["is_expired"] and not prev_map.get(name, {}).get("is_expired", False)
    ]
    new_legacy = [
        name
        for name in new_assets
        if current_map[name]["family"] in {"Weak-Legacy", "RSA", "ECC", "X25519"}
    ]

    summary = {
        "new_assets": new_assets[:50],
        "removed_assets": removed_assets[:50],
        "changed_algorithms": changed_algorithms[:50],
        "newly_expired_certs": newly_expired[:50],
        "new_legacy_assets": new_legacy[:50],
        "asset_snapshot": current_map,
    }

    db.execute(
        """
        INSERT INTO enterprise_scan_history (
            scan_id, source_type, target_label, asset_count,
            new_assets_count, removed_assets_count, changed_algorithms_count,
            summary_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scan_id,
            source_type,
            target_label,
            len(current_map),
            len(new_assets),
            len(removed_assets),
            len(changed_algorithms),
            json.dumps(summary),
            now_iso,
        ),
    )
    db.commit()
    return {
        "scan_id": scan_id,
        "source_type": source_type,
        "target_label": target_label,
        "asset_count": len(current_map),
        "new_assets_count": len(new_assets),
        "removed_assets_count": len(removed_assets),
        "changed_algorithms_count": len(changed_algorithms),
        "newly_expired_certs_count": len(newly_expired),
        "new_legacy_assets_count": len(new_legacy),
        "diff": {k: v for k, v in summary.items() if k != "asset_snapshot"},
        "created_at": now_iso,
    }


def scan_enterprise_target(db: sqlite3.Connection, target_path: str) -> dict[str, object]:
    """Run safe read-only directory scan, sync enterprise inventory, and record diff."""
    scan_res = execute_and_persist_scan(target_path, db)
    synced = sync_inventory_from_existing_tables(db)
    diff_res = _record_scan_diff(
        db,
        scan_id=str(scan_res["scan_id"]),
        source_type="directory_scan",
        target_label=str(scan_res["target_path"]),
    )
    return {
        **scan_res,
        "enterprise_assets_synced": synced,
        "monitoring_diff": diff_res,
    }


def import_certificate_bundle(
    db: sqlite3.Connection,
    pem_bundle: str,
    source_label: str = "manual_bundle_import",
) -> dict[str, object]:
    """Import one or more public X.509 PEM certificates; reject private keys strictly."""
    if any(marker in pem_bundle for marker in PRIVATE_KEY_MARKERS):
        raise ValueError("Private key material detected in certificate bundle; import rejected.")

    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        pem_bundle,
        flags=re.DOTALL,
    )
    if not blocks:
        raise ValueError("No valid PEM X.509 certificate blocks found.")

    now_iso = datetime.now(timezone.utc).isoformat()
    source_id = str(uuid.uuid4())
    db.execute(
        """
        INSERT INTO certificate_sources (source_id, source_type, target, collected_at, record_count, status)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (source_id, "bundle_import", source_label, now_iso, len(blocks), "ok"),
    )

    imported: list[dict[str, object]] = []
    for idx, block in enumerate(blocks):
        parsed = parse_x509_bytes(block.encode("utf-8"))
        cert_id = str(uuid.uuid4())
        db.execute(
            """
            INSERT INTO certificates (
                cert_id, source_id, subject, issuer, serial_number, not_before, not_after,
                signature_algorithm, public_key_algorithm, public_key_bits,
                key_usage_json, ext_key_usage_json, san_json,
                is_self_signed, is_expired, days_until_expiry, warnings_json,
                sha256_fingerprint, collected_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                cert_id,
                source_id,
                parsed.subject,
                parsed.issuer,
                parsed.serial_number,
                parsed.not_before,
                parsed.not_after,
                parsed.signature_algorithm,
                parsed.public_key_algorithm,
                parsed.public_key_bits,
                json.dumps(parsed.key_usage),
                json.dumps(parsed.ext_key_usage),
                json.dumps(parsed.san),
                int(parsed.is_self_signed),
                int(parsed.is_expired),
                parsed.days_until_expiry,
                json.dumps(parsed.warnings),
                parsed.sha256_fingerprint,
                now_iso,
            ),
        )
        imported.append(
            {
                "cert_id": cert_id,
                "index": idx,
                "subject": parsed.subject,
                "public_key_algorithm": parsed.public_key_algorithm,
                "public_key_bits": parsed.public_key_bits,
                "days_until_expiry": parsed.days_until_expiry,
                "is_expired": parsed.is_expired,
            }
        )
    db.commit()
    synced = sync_inventory_from_existing_tables(db)
    diff_res = _record_scan_diff(
        db,
        scan_id=source_id,
        source_type="certificate_bundle_import",
        target_label=source_label,
    )
    return {
        "source_id": source_id,
        "imported_count": len(imported),
        "enterprise_assets_synced": synced,
        "certificates": imported,
        "monitoring_diff": diff_res,
    }


def import_inventory_records(
    db: sqlite3.Connection,
    records: list[dict[str, object]],
    source_label: str = "json_inventory_import",
) -> dict[str, object]:
    """Import structured enterprise asset records with strict secret/private-key exclusion."""
    if not records:
        raise ValueError("Inventory import requires at least one record.")

    now_iso = datetime.now(timezone.utc).isoformat()
    scan_id = str(uuid.uuid4())
    imported_count = 0

    for item in records:
        serialized = json.dumps(item)
        if any(marker in serialized for marker in PRIVATE_KEY_MARKERS):
            raise ValueError("Private key material detected in inventory record; import rejected.")
        cleaned = {
            k: ("[REDACTED_SECRET]" if str(k).lower() in SECRET_KEY_NAMES else v)
            for k, v in item.items()
        }
        algo = str(cleaned.get("algorithm") or "Unknown")
        name = str(cleaned.get("asset_name") or f"imported-asset-{imported_count + 1}")
        cat = str(cleaned.get("asset_category") or "application")
        key_size = cleaned.get("key_size")
        app = str(cleaned.get("associated_app") or name)
        db.execute(
            """
            INSERT INTO enterprise_assets (
                asset_id, asset_name, asset_category, discovery_source, algorithm,
                algorithm_family, key_size, associated_app, cert_validity_days, is_expired,
                evidence_provenance, assessment_status, scan_id, redacted_snippet, discovered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                name,
                cat,
                f"import:{source_label}",
                algo,
                _classify_family(algo),
                int(key_size) if isinstance(key_size, (int, float)) else _extract_key_size(algo),
                app,
                int(cleaned["cert_validity_days"]) if isinstance(cleaned.get("cert_validity_days"), (int, float)) else None,
                1 if bool(cleaned.get("is_expired", False)) else 0,
                f"observed:import:{source_label}",
                "observed",
                scan_id,
                str(cleaned.get("notes") or "")[:160],
                now_iso,
            ),
        )
        imported_count += 1

    db.commit()
    diff_res = _record_scan_diff(
        db,
        scan_id=scan_id,
        source_type="inventory_import",
        target_label=source_label,
    )
    return {
        "scan_id": scan_id,
        "imported_count": imported_count,
        "monitoring_diff": diff_res,
    }


def list_enterprise_assets(
    db: sqlite3.Connection,
    *,
    algorithm_family: str | None = None,
    asset_category: str | None = None,
    limit: int = 200,
) -> list[dict[str, object]]:
    sync_inventory_from_existing_tables(db)
    query = "SELECT * FROM enterprise_assets WHERE 1=1"
    params: list[object] = []
    if algorithm_family:
        query += " AND algorithm_family = ?"
        params.append(algorithm_family)
    if asset_category:
        query += " AND asset_category = ?"
        params.append(asset_category)
    query += " ORDER BY discovered_at DESC LIMIT ?"
    params.append(limit)
    rows = db.execute(query, tuple(params)).fetchall()
    return [dict(r) for r in rows]


def get_inventory_history(db: sqlite3.Connection, limit: int = 30) -> list[dict[str, object]]:
    rows = db.execute(
        "SELECT * FROM enterprise_scan_history ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    out: list[dict[str, object]] = []
    for r in rows:
        summary = json.loads(r["summary_json"] or "{}")
        out.append(
            {
                "scan_id": r["scan_id"],
                "source_type": r["source_type"],
                "target_label": r["target_label"],
                "asset_count": r["asset_count"],
                "new_assets_count": r["new_assets_count"],
                "removed_assets_count": r["removed_assets_count"],
                "changed_algorithms_count": r["changed_algorithms_count"],
                "diff": {k: v for k, v in summary.items() if k != "asset_snapshot"},
                "created_at": r["created_at"],
            }
        )
    return out
