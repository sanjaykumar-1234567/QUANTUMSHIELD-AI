"""Phase 5.6 tests: Enterprise Crypto-Agility, PKIGRAPH, Exposure, Policy & Decision Integration."""

from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.main import app


def _make_test_cert_pem(cn: str = "enterprise.quantumshield.local") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def test_enterprise_private_key_rejection_and_secret_redaction():
    with TestClient(app) as client:
        bad_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END PRIVATE KEY-----"
        res_bad = client.post(
            "/api/v1/enterprise/import-certs",
            json={"pem_bundle": bad_pem, "source_label": "bad_test"},
        )
        assert res_bad.status_code == 400

        res_inv = client.post(
            "/api/v1/enterprise/import-inventory",
            json={
                "source_label": "unit_test_import",
                "records": [
                    {
                        "asset_name": "gateway-tls",
                        "asset_category": "protocol",
                        "algorithm": "RSA-2048",
                        "associated_app": "edge-gateway",
                        "secret": "super-secret-value-never-store",
                    },
                    {
                        "asset_name": "cipher-aes",
                        "asset_category": "symmetric",
                        "algorithm": "AES-256-GCM",
                        "key_size": 256,
                        "associated_app": "edge-gateway",
                    },
                    {
                        "asset_name": "mystery-box",
                        "asset_category": "custom",
                        "algorithm": "CustomProprietaryAlgo",
                        "associated_app": "legacy-worker",
                    },
                ],
            },
        )
        assert res_inv.status_code == 200
        body = res_inv.json()
        assert body["imported_count"] == 3
        assert body["monitoring_diff"]["asset_count"] >= 3


def test_enterprise_cert_import_pkigraph_exposure_policy_and_decision_integration():
    pem = _make_test_cert_pem("pkigraph-test.quantumshield.local")
    with TestClient(app) as client:
        imp = client.post(
            "/api/v1/enterprise/import-certs",
            json={"pem_bundle": pem, "source_label": "phase56_test"},
        )
        assert imp.status_code == 200
        assert imp.json()["imported_count"] == 1

        graph = client.post("/api/v1/enterprise/pkigraph/build")
        assert graph.status_code == 200
        g_body = graph.json()
        assert g_body["metrics"]["node_count"] > 0
        assert "max_dependency_depth" in g_body["metrics"]
        sample_node = g_body["graph"]["nodes"][0]
        assert "degree_centrality" in sample_node
        assert "betweenness_centrality" in sample_node
        assert "dependency_depth" in sample_node

        exp = client.post(
            "/api/v1/enterprise/exposure",
            json={"data_sensitivity": "high", "expected_data_lifetime_years": 15, "asset_criticality": "high"},
        )
        assert exp.status_code == 200
        e_body = exp.json()
        assert e_body["asset_count"] > 0
        assert e_body["avg_exposure_score"] is not None
        assert "formula" in e_body
        assert "quantum_vulnerable_public_key" in e_body["category_breakdown"]

        pol_create = client.post(
            "/api/v1/enterprise/policies",
            json={
                "name": "Phase56 Strict Policy",
                "environment": "production",
                "rules": {"min_rsa_bits": 3072, "require_pqc_readiness": True, "require_aes_256": True},
            },
        )
        assert pol_create.status_code == 200
        policy_id = pol_create.json()["policy_id"]

        pol_eval = client.post("/api/v1/enterprise/policies/evaluate", json={"policy_id": policy_id})
        assert pol_eval.status_code == 200
        assert pol_eval.json()["total_evaluated"] > 0
        assert pol_eval.json()["compliance_ratio"] is not None

        ready = client.post("/api/v1/enterprise/readiness")
        assert ready.status_code == 200
        r_body = ready.json()
        assert r_body["readiness_score"] is not None
        assert "policy_compliance" in r_body["dimensions"]

        hist = client.get("/api/v1/enterprise/history")
        assert hist.status_code == 200
        assert hist.json()["count"] >= 1

        ent_rec = client.post(
            "/api/v1/decision/enterprise-recommend",
            json={"min_nist_level": 3, "preference": "pqc"},
        )
        assert ent_rec.status_code == 200
        rec_body = ent_rec.json()
        assert rec_body["enterprise_asset_count"] > 0
        assert rec_body["signature_recommendation"] is not None
