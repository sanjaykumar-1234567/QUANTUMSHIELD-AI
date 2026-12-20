"""Phase 5.8 tests: SIGNSENTRY Digital Integrity, Detached Envelopes, Merkle & Transparency Log."""

import hashlib
from fastapi.testclient import TestClient

from app.database.session import get_connection
from app.main import app


def test_signsentry_signing_verification_tamper_and_security_guards():
    with TestClient(app) as client:
        caps = client.get("/api/v1/integrity/capabilities")
        assert caps.status_code == 200
        assert len(caps.json()["algorithms"]) == 12

        # Path traversal rejection
        bad_name = client.post(
            "/api/v1/integrity/sign",
            json={"filename": "../../etc/passwd", "content_text": "hello", "algorithm": "ECDSA-P256"},
        )
        assert bad_name.status_code == 400

        # Sign & independently verify ECDSA-P256, RSA-2048, and ML-DSA-65 (if liboqs available)
        for alg in ("ECDSA-P256", "RSA-2048", "ML-DSA-65"):
            res = client.post(
                "/api/v1/integrity/sign",
                json={"filename": "release.json", "content_text": '{"v":1}', "algorithm": alg},
            )
            assert res.status_code == 200
            body = res.json()
            if not body["supported"]:
                continue
            assert body["verified"] is True
            env = body["envelope"]
            assert "private_key" not in env

            ok = client.post("/api/v1/integrity/verify", json={"content_text": '{"v":1}', "envelope": env})
            assert ok.status_code == 200
            assert ok.json()["valid"] is True

            # Modified artifact
            bad_msg = client.post("/api/v1/integrity/verify", json={"content_text": '{"v":2}', "envelope": env})
            assert bad_msg.status_code == 200
            assert bad_msg.json()["valid"] is False

            # Modified signature
            bad_sig_env = {**env, "signature_hex": "00" + env["signature_hex"][2:]}
            bad_sig = client.post("/api/v1/integrity/verify", json={"content_text": '{"v":1}', "envelope": bad_sig_env})
            assert bad_sig.status_code == 200
            assert bad_sig.json()["valid"] is False

            # Invalid hex key
            bad_key_env = {**env, "public_key_hex": "zzzz"}
            bad_key = client.post("/api/v1/integrity/verify", json={"content_text": '{"v":1}', "envelope": bad_key_env})
            assert bad_key.status_code == 200
            assert bad_key.json()["valid"] is False


def test_signsentry_batch_merkle_transparency_trust_benchmark_and_exports():
    with TestClient(app) as client:
        # Batch sign + verify with one missing & one tampered
        bs = client.post(
            "/api/v1/integrity/batch/sign",
            json={
                "algorithm": "ECDSA-P256",
                "items": [
                    {"filename": "a.txt", "content_text": "alpha"},
                    {"filename": "b.txt", "content_text": "beta"},
                ],
            },
        )
        assert bs.status_code == 200
        assert bs.json()["valid_count"] == 2
        env_a = bs.json()["results"][0]["envelope"]

        bv = client.post(
            "/api/v1/integrity/batch/verify",
            json={
                "items": [
                    {"filename": "a.txt", "content_text": "alpha", "envelope": env_a},
                    {"filename": "b.txt", "content_text": "tampered", "envelope": bs.json()["results"][1]["envelope"]},
                    {"filename": "missing.txt", "content_text": None, "envelope": None},
                ]
            },
        )
        assert bv.status_code == 200
        assert bv.json()["valid_count"] == 1
        assert bv.json()["invalid_count"] == 1
        assert bv.json()["missing_count"] == 1

        # Empty & odd-leaf Merkle trees + deterministic root + proof verification
        empty_t = client.post("/api/v1/integrity/merkle/build", json={"items": [], "hash_algorithm": "SHA3-256"})
        assert empty_t.status_code == 200
        assert empty_t.json()["leaf_count"] == 0

        odd_t1 = client.post("/api/v1/integrity/merkle/build", json={"items": ["x", "y", "z"], "hash_algorithm": "SHA-256"})
        odd_t2 = client.post("/api/v1/integrity/merkle/build", json={"items": ["x", "y", "z"], "hash_algorithm": "SHA-256"})
        assert odd_t1.json()["root_hex"] == odd_t2.json()["root_hex"]

        proof = client.post("/api/v1/integrity/merkle/proof", json={"tree_id": odd_t1.json()["tree_id"], "leaf_index": 2})
        assert proof.status_code == 200
        ver_ok = client.post(
            "/api/v1/integrity/merkle/verify",
            json={
                "leaf_text": "z",
                "proof": proof.json()["proof"],
                "expected_root_hex": odd_t1.json()["root_hex"],
                "hash_algorithm": "SHA-256",
            },
        )
        assert ver_ok.json()["valid"] is True

        ver_bad = client.post(
            "/api/v1/integrity/merkle/verify",
            json={
                "leaf_text": "z-tampered",
                "proof": proof.json()["proof"],
                "expected_root_hex": odd_t1.json()["root_hex"],
                "hash_algorithm": "SHA-256",
            },
        )
        assert ver_bad.json()["valid"] is False

        # Transparency log append & verify + tamper detection
        app_log = client.post(
            "/api/v1/integrity/transparency/append",
            json={
                "artifact_digest": env_a["artifact_digest"],
                "envelope_digest": hashlib.sha256(env_a["envelope_id"].encode()).hexdigest(),
                "public_key_fingerprint": env_a["public_key_fingerprint"],
                "algorithm": "ECDSA-P256",
                "merkle_root_ref": odd_t1.json()["root_hex"],
            },
        )
        assert app_log.status_code == 200
        assert client.get("/api/v1/integrity/transparency/verify").json()["chain_valid"] is True

        # Certificate trust separation
        trust = client.post(
            "/api/v1/integrity/certificates/assess",
            json={"public_key_fingerprint": env_a["public_key_fingerprint"], "signature_valid": True},
        )
        assert trust.status_code == 200
        assert trust.json()["signature_valid"] is True
        assert trust.json()["signer_trusted_under_policy"] is False

        # Benchmark + Recommend
        b1 = client.post("/api/v1/integrity/benchmark", json={"algorithm": "ECDSA-P256", "repetitions": 20, "warmup": 2})
        b2 = client.post("/api/v1/integrity/benchmark", json={"algorithm": "RSA-2048", "repetitions": 20, "warmup": 2})
        assert b1.status_code == 200 and b2.status_code == 200
        rec = client.post("/api/v1/integrity/recommend", json={})
        assert rec.status_code == 200
        assert rec.json()["status"] == "recommended"

        # Exports
        assert client.get("/api/v1/integrity/export.json").status_code == 200
        assert "bench_id,created_at,algorithm" in client.get("/api/v1/integrity/export.csv").text
        assert client.get("/api/v1/integrity/export.pdf").content.startswith(b"%PDF-")

        # Clean up test transparency record tampering check in isolated connection
        conn = get_connection()
        try:
            conn.execute("UPDATE signsentry_transparency_log SET algorithm = 'TAMPERED' WHERE record_id = ?", (app_log.json()["record_id"],))
            conn.commit()
            assert client.get("/api/v1/integrity/transparency/verify").json()["chain_valid"] is False
            # Restore so persistent DB stays clean
            conn.execute("UPDATE signsentry_transparency_log SET algorithm = 'ECDSA-P256' WHERE record_id = ?", (app_log.json()["record_id"],))
            conn.commit()
        finally:
            conn.close()
