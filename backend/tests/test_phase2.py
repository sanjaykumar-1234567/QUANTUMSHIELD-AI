"""Phase 2 comprehensive verification tests for QUANTUMSHIELD AI."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.benchmark.runner import get_pqc_capabilities, run_benchmark_suite  # noqa: E402
from app.certificates.parser import parse_x509_bytes  # noqa: E402
from app.database.session import get_connection, init_db  # noqa: E402
from app.discovery.scanner import scan_directory  # noqa: E402
from app.integrity.manifests import parse_manifest_content  # noqa: E402
from app.main import app  # noqa: E402


def _make_self_signed_cert_pem(days_offset_start: int = -1, days_offset_end: int = 10) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.quantumshield.local")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=days_offset_start))
        .not_valid_after(now + timedelta(days=days_offset_end))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("test.quantumshield.local")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def test_pqc_capability_detection_does_not_crash():
    caps = get_pqc_capabilities()
    assert "available" in caps
    assert isinstance(caps["ml_kem"], list)


def test_benchmark_persistence_and_retrieval():
    init_db()
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/benchmark/run",
            json={
                "algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM", "ML-KEM-768"],
                "repetitions": 3,
                "warmup_iterations": 1,
                "payload_bytes": 256,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["data_origin"] == "measured"
        assert len(body["measurements"]) >= 8

        runs_resp = client.get("/api/v1/benchmark/runs?limit=5")
        assert runs_resp.status_code == 200
        assert runs_resp.json()["count"] >= 1


def test_invalid_signature_rejection():
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    sig = priv.sign(b"authentic-message", ec.ECDSA(hashes.SHA256()))
    try:
        pub.verify(sig, b"tampered-message", ec.ECDSA(hashes.SHA256()))
        assert False, "Tampered message verification should fail"
    except Exception:
        assert True


def test_x509_parsing_expiry_and_private_key_rejection():
    pem_expiring = _make_self_signed_cert_pem(-5, 10)
    parsed = parse_x509_bytes(pem_expiring)
    assert parsed.is_self_signed is True
    assert parsed.is_expired is False
    assert parsed.days_until_expiry <= 10
    assert any("expires soon" in w.lower() for w in parsed.warnings)

    pem_expired = _make_self_signed_cert_pem(-30, -1)
    parsed_exp = parse_x509_bytes(pem_expired)
    assert parsed_exp.is_expired is True

    # Private key rejection
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    try:
        parse_x509_bytes(priv_pem)
        assert False, "Private key input must be rejected"
    except ValueError:
        assert True


def test_content_aware_secret_exclusion_regardless_of_extension():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "innocent.txt").write_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n",
            encoding="utf-8",
        )
        scan = scan_directory(str(root))
        assert scan.secrets_redacted_count >= 1
        assert all("b3BlbnNzaC1rZXktdjE" not in f.redacted_snippet for f in scan.findings)


def test_manifest_parsing_and_integrity_persistence():
    deps_req = parse_manifest_content("requirements.txt", "cryptography==41.0.0\n# comment\n")
    assert len(deps_req) == 1
    assert deps_req[0].package_name == "cryptography"

    deps_pkg = parse_manifest_content("package.json", '{"dependencies":{"crypto-js":"^4.2.0"}}')
    assert len(deps_pkg) == 1
    assert deps_pkg[0].ecosystem == "npm"

    with TestClient(app) as client:
        resp = client.post("/api/v1/integrity/sample-scan")
        assert resp.status_code == 200
        assert resp.json()["dependencies_scanned"] >= 3

        findings_resp = client.get("/api/v1/integrity/findings")
        assert findings_resp.status_code == 200
        mal_ids = [
            f["vuln_id"]
            for f in findings_resp.json()["findings"]
            if f["source"] == "openssf_malicious"
        ]
        assert "MAL-2025-0001-SAMPLE" in mal_ids


def test_graph_build_and_ai_experiments():
    with TestClient(app) as client:
        # Ensure certificate & graph build work end-to-end
        pem = _make_self_signed_cert_pem(-1, 20).decode("utf-8")
        c_resp = client.post("/api/v1/certificates/parse", json={"pem_content": pem, "label": "pytest"})
        assert c_resp.status_code == 200

        g_resp = client.post("/api/v1/graph/build")
        assert g_resp.status_code == 200
        assert g_resp.json()["metrics"]["node_count"] >= 3

        # Ensure >= 12 measured rows exist for AI latency baseline
        client.post(
            "/api/v1/benchmark/run",
            json={"algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM"], "repetitions": 3, "warmup_iterations": 1},
        )
        client.post(
            "/api/v1/benchmark/run",
            json={"algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM"], "repetitions": 3, "warmup_iterations": 1},
        )
        ai_resp = client.post("/api/v1/ai/experiments/latency?random_seed=42")
        assert ai_resp.status_code == 200
        ai_body = ai_resp.json()
        assert ai_body["status"] == "trained"
        assert "mae_ms" in ai_body["metrics"]
        assert "shap_mean_abs" in ai_body
