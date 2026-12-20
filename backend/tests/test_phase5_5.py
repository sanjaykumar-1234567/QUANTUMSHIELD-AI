"""Phase 5.5 verification tests: Decision Intelligence Engine."""

from pathlib import Path
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.decision.optimizer import _is_dominated  # noqa: E402
from app.main import app  # noqa: E402


def test_pareto_dominance_known_cases():
    # Candidate A dominates B (strictly lower latency, equal on all other dims)
    a = {"latency_ms": 0.1, "public_key_bytes": 1000, "artifact_bytes": 2000, "migration_complexity": 5.0, "quantum_score": 100.0}
    b = {"latency_ms": 0.5, "public_key_bytes": 1000, "artifact_bytes": 2000, "migration_complexity": 5.0, "quantum_score": 100.0}
    c = {"latency_ms": 0.5, "public_key_bytes": 500, "artifact_bytes": 2000, "migration_complexity": 5.0, "quantum_score": 100.0}
    assert _is_dominated(b, a) is True
    assert _is_dominated(a, b) is False
    # A and C are mutually non-dominated (A faster, C smaller pubkey)
    assert _is_dominated(c, a) is False
    assert _is_dominated(a, c) is False


def test_decision_recommend_optimize_agility_whatif_and_protocol():
    with TestClient(app) as client:
        # Ensure at least 1 classical benchmark exists for measured evidence
        client.post(
            "/api/v1/benchmark/run",
            json={"algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM"], "repetitions": 3, "warmup_iterations": 1},
        )

        # 1. Invalid category rejected
        bad = client.post("/api/v1/decision/recommend", json={"operation_category": "invalid_cat"})
        assert bad.status_code == 400

        # 2. Valid signature recommendation (PQC) - never recommends KEM
        rec = client.post(
            "/api/v1/decision/recommend",
            json={"operation_category": "signature", "preference": "pqc", "min_nist_level": 2},
        )
        assert rec.status_code == 200
        rb = rec.json()
        assert rb["recommended"]["primitive_type"] == "signature"
        assert rb["recommended"]["quantum_status"] == "quantum_safe"
        assert len(rb["rejected_candidates"]) >= 1

        # History persisted
        hist = client.get("/api/v1/decision/recommendations")
        assert hist.status_code == 200
        assert hist.json()["count"] >= 1

        # 3. Multi-objective optimization + weight sensitivity
        opt1 = client.post(
            "/api/v1/decision/optimize",
            json={"operation_category": "signature", "weights": {"latency": 0.6, "quantum_safety": 0.1, "artifact_size": 0.1, "pubkey_size": 0.1, "complexity": 0.1}},
        )
        assert opt1.status_code == 200
        ob1 = opt1.json()
        assert ob1["status"] == "optimized"
        assert len(ob1["pareto_front"]) >= 1

        # 4. Crypto-agility assessment (handles empty or populated inventory honestly)
        ag = client.post("/api/v1/decision/agility")
        assert ag.status_code == 200
        ab = ag.json()
        assert ab["confidence_level"] in {"insufficient_data", "low", "medium", "high"}
        if ab["inventory_coverage"] == 0:
            assert ab["readiness_score"] is None

        # 5. What-If migration with budget constraint
        wi = client.post(
            "/api/v1/decision/what-if",
            json={
                "strategy": "phased",
                "max_effort_days": 10.0,
                "custom_assets": [
                    {"asset_name": "gw", "algorithm": "X25519", "criticality": "critical", "dependencies_count": 3},
                    {"asset_name": "auth", "algorithm": "RSA", "criticality": "high", "dependencies_count": 2},
                ],
            },
        )
        assert wi.status_code == 200
        assert wi.json()["data_origin"] == "simulated"
        assert "effort_uncertainty_range_days" in wi.json()

        # 6. Protocol trade-offs
        pt = client.post("/api/v1/decision/protocol-tradeoffs", json={"mtu_bytes": 1400, "simulated_rtt_ms": 30.0})
        assert pt.status_code == 200
        assert pt.json()["mss_bytes"] == 1360
        assert len(pt.json()["comparisons"]) == 5
