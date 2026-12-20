"""Phase 1 verification test suite for QUANTUMSHIELD AI backend."""

from pathlib import Path
import sys
import tempfile

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.benchmark.runner import get_pqc_capabilities, run_benchmark_suite  # noqa: E402
from app.database.session import init_db  # noqa: E402
from app.discovery.scanner import scan_directory  # noqa: E402
from app.main import app  # noqa: E402


def test_health_and_sqlite_init():
    init_db()
    with TestClient(app) as client:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["database"] == "connected"


def test_crypto_standards_endpoint():
    with TestClient(app) as client:
        resp = client.get("/api/v1/crypto/standards")
        assert resp.status_code == 200
        algos = {s["algorithm"] for s in resp.json()["standards"]}
        assert {"ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s", "RSA-2048", "AES-256-GCM"} <= algos


def test_benchmark_runner_real_and_honest_pqc():
    res = run_benchmark_suite(
        algorithms=["ECDSA-P256", "X25519", "AES-256-GCM", "ML-KEM-768"],
        repetitions=3,
        payload_bytes=256,
    )
    by_algo = {(m.algorithm, m.operation): m for m in res.measurements}
    assert by_algo[("ECDSA-P256", "sign")].supported is True
    assert by_algo[("ECDSA-P256", "sign")].mean_ms > 0
    assert by_algo[("X25519", "shared_secret")].public_key_bytes == 32
    assert by_algo[("AES-256-GCM", "encrypt")].supported is True
    if get_pqc_capabilities()["available"]:
        assert by_algo[("ML-KEM-768", "keygen")].supported is True
        assert by_algo[("ML-KEM-768", "keygen")].mean_ms > 0
    else:
        assert by_algo[("ML-KEM-768", "keygen")].supported is False
        assert "not natively supported" in (by_algo[("ML-KEM-768", "keygen")].limitation_reason or "")


def test_discovery_redacts_secrets_and_private_keys():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "app.py").write_text(
            'api_key = "SUPER_SECRET_TOKEN_12345"\nalgo = "RSA-2048"\n',
            encoding="utf-8",
        )
        (root / "server.key").write_text(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEASECRET\n-----END RSA PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        scan = scan_directory(str(root))
        assert scan.secrets_redacted_count >= 2
        joined = " ".join(f.redacted_snippet for f in scan.findings)
        assert "SUPER_SECRET_TOKEN_12345" not in joined
        assert "MIIEpAIBAAKCAQEASECRET" not in joined
