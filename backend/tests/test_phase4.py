"""Phase 4 verification tests: group-CV AI, modified-signature rejection, and JSON/CSV/PDF reports."""

from pathlib import Path
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.main import app  # noqa: E402


def test_integrity_timing_and_modified_signature_rejection():
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/integrity/sign-artifact",
            json={
                "filename": "phase4_check.bin",
                "content_text": "quantumshield-phase4-integrity",
                "algorithm": "ECDSA-P256",
                "run_tamper_test": True,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["sign_ms"] >= 0.0
        assert body["verify_ms"] >= 0.0
        assert body["modified_message_rejected"] is True
        assert body["modified_signature_rejected"] is True
        assert body["tamper_rejected"] is True


def test_ai_group_split_cv_baselines_and_shap_consistency():
    with TestClient(app) as client:
        # Ensure sufficient distinct groups in SQLite
        client.post(
            "/api/v1/benchmark/run",
            json={"algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM"], "repetitions": 3, "warmup_iterations": 1},
        )
        client.post(
            "/api/v1/benchmark/run",
            json={"algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM"], "repetitions": 3, "warmup_iterations": 1},
        )
        lat = client.post("/api/v1/ai/experiments/latency?random_seed=42")
        assert lat.status_code == 200
        lb = lat.json()
        assert lb["status"] == "trained"
        assert "baseline_mean_mae_ms" in lb["metrics"]
        assert "baseline_ridge_mae_ms" in lb["metrics"]
        assert lb["shap_consistent"] is True
        assert "cv_summary" in lb

        # Test deduplicated migration priority experiment
        custom = [
            {"asset_name": "a1", "algorithm": "RSA", "criticality": "critical", "dependencies_count": 4},
            {"asset_name": "a2", "algorithm": "X25519", "criticality": "high", "dependencies_count": 3},
            {"asset_name": "a3", "algorithm": "ECC/ECDSA", "criticality": "medium", "dependencies_count": 2},
            {"asset_name": "a4", "algorithm": "AES-128", "criticality": "low", "dependencies_count": 1},
            {"asset_name": "a5", "algorithm": "Legacy-TLS", "criticality": "critical", "dependencies_count": 5},
        ]
        client.post("/api/v1/migration/compare", json=custom)
        mp = client.post("/api/v1/ai/experiments/migration-priority?random_seed=42")
        assert mp.status_code == 200
        mb = mp.json()
        assert mb["status"] == "trained"
        assert "baseline_ridge_mae" in mb["metrics"]
        assert mb["shap_consistent"] is True


def test_reports_compile_csv_and_pdf_exports():
    with TestClient(app) as client:
        comp = client.get("/api/v1/reports/compile")
        assert comp.status_code == 200
        cb = comp.json()
        assert "measured_data" in cb
        assert "ai_predictions" in cb
        assert "simulated_scenarios" in cb

        csv_resp = client.get("/api/v1/reports/export.csv")
        assert csv_resp.status_code == 200
        assert "algorithm,primitive_type" in csv_resp.text

        pdf_resp = client.get("/api/v1/reports/export.pdf")
        assert pdf_resp.status_code == 200
        assert pdf_resp.content.startswith(b"%PDF-1.4")
