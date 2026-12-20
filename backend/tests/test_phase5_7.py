"""Phase 5.7 tests: PROTOGUARD Advanced Hybrid Protocol & Network Intelligence."""

from fastapi.testclient import TestClient

from app.main import app


def test_protoguard_capabilities_kex_and_tamper_rejection():
    with TestClient(app) as client:
        caps = client.get("/api/v1/protocol/capabilities")
        assert caps.status_code == 200
        c_body = caps.json()
        assert "liboqs_available" in c_body
        algs = {a["algorithm"]: a for a in c_body["algorithms"]}
        assert algs["X25519"]["supported"] is True
        assert algs["ECDH-P256"]["supported"] is True

        for alg in ("X25519", "ECDH-P256", "ML-KEM-768", "X25519+ML-KEM-768"):
            res = client.post("/api/v1/protocol/execute", json={"algorithm": alg})
            assert res.status_code == 200
            body = res.json()
            if body["supported"]:
                assert body["shared_secret_verified"] is True
                assert body["tamper_rejected"] is True
                assert body["malformed_rejected"] is True
                assert body["provenance"] == "actual_crypto_operation"
            else:
                assert body["provenance"] == "unavailable_dependency"

        bad = client.post("/api/v1/protocol/execute", json={"algorithm": "NONEXISTENT-KEX"})
        assert bad.status_code == 400


def test_protoguard_benchmark_simulation_compat_recommend_enterprise_and_exports():
    with TestClient(app) as client:
        b1 = client.post("/api/v1/protocol/benchmark", json={"algorithm": "X25519", "repetitions": 20, "warmup": 2})
        assert b1.status_code == 200
        assert b1.json()["supported"] is True
        assert b1.json()["operations"][0]["p95_ms"] is not None

        b2 = client.post("/api/v1/protocol/benchmark", json={"algorithm": "ECDH-P256", "repetitions": 20, "warmup": 2})
        assert b2.status_code == 200
        assert b2.json()["supported"] is True

        sim = client.post(
            "/api/v1/protocol/handshake/simulate",
            json={
                "algorithm": "X25519+ML-KEM-768",
                "profile_name": "constrained_network",
                "cert_chain_bytes": 3200,
            },
        )
        assert sim.status_code == 200
        s_body = sim.json()
        # Verify non-double-counting wire formula: 1216 + 1120 + 3200 = 5536 payload bytes
        assert s_body["sizes"]["crypto_payload_bytes"] == 5536
        assert s_body["sizes"]["wire_bytes"] == 5536 + (s_body["transport_model"]["packet_count"] * 45)
        assert s_body["transport_model"]["fragmentation_count"] == s_body["transport_model"]["packet_count"] - 1

        net_cmp = client.post("/api/v1/protocol/network/compare", json={"profile_name": "high_latency_wan"})
        assert net_cmp.status_code == 200
        assert len(net_cmp.json()["comparisons"]) >= 5

        compat = client.post(
            "/api/v1/protocol/compatibility",
            json={"algorithm": "X25519+ML-KEM-768", "mtu_bytes": 1500, "cert_algorithm": "ML-DSA-65"},
        )
        assert compat.status_code == 200
        assert compat.json()["status"] in {"warning", "blocked", "compatible"}

        rec = client.post("/api/v1/protocol/recommend", json={})
        assert rec.status_code == 200
        assert rec.json()["status"] == "recommended"
        assert rec.json()["recommended_algorithm"] is not None

        # Enterprise integration
        ent = client.get("/api/v1/protocol/enterprise")
        assert ent.status_code == 200
        if ent.json()["affected_assets"]:
            aid = ent.json()["affected_assets"][0]["asset_id"]
            link = client.post(
                f"/api/v1/protocol/enterprise/{aid}",
                json={"protocol_ref_id": sim.json()["sim_id"], "notes": "phase57 test link"},
            )
            assert link.status_code == 200
            assert link.json()["links_count"] >= 1

        assert client.get("/api/v1/protocol/export.json").status_code == 200
        csv_res = client.get("/api/v1/protocol/export.csv")
        assert csv_res.status_code == 200
        assert "bench_id,created_at,algorithm" in csv_res.text
        pdf_res = client.get("/api/v1/protocol/export.pdf")
        assert pdf_res.status_code == 200
        assert pdf_res.content.startswith(b"%PDF-")
