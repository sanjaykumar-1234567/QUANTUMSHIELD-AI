"""Safe, read-only enterprise cryptographic asset discovery engine.

Design Guarantees:
- Operates ONLY on an explicitly selected target directory.
- Content-aware secret & private-key detection regardless of file extension.
- Never exposes, logs, stores, or returns private keys, passwords, API tokens, or secrets.
- Enforces file-count and file-size bounds.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import re
import uuid

from app.certificates.parser import parse_x509_bytes

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}

SECRET_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"),
    re.compile(r"PuTTY-User-Key-File"),
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]?[^\s'\"]+"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*"),
]

PRIVATE_KEY_BYTE_MARKERS = (
    b"PRIVATE KEY-----",
    b"OPENSSH PRIVATE KEY",
    b"PuTTY-User-Key-File",
    b"-----BEGIN PGP PRIVATE KEY BLOCK-----",
)

CRYPTO_PATTERNS: list[tuple[str, str, str, str, str]] = [
    ("algorithm_ref", "RSA", "high", r"\bRSA(?:[-_ ]?(?:1024|2048|3072|4096))?\b", "Plan migration of RSA signatures/KEX to ML-DSA / ML-KEM."),
    ("algorithm_ref", "X25519", "high", r"\bX25519\b", "Plan migration of X25519 KEX to ML-KEM-768 or hybrid X25519MLKEM768."),
    ("algorithm_ref", "ECC/ECDSA", "high", r"\b(?:ECDSA|ECDH|secp256r1|secp384r1|prime256v1|Ed25519)\b", "Plan migration of ECC/ECDSA/ECDH to ML-KEM / ML-DSA or hybrid."),
    ("outdated_config", "Weak-Hash/Cipher", "critical", r"\b(?:MD5|SHA-?1|DES|3DES|RC4)\b", "Replace deprecated cryptographic primitives immediately."),
    ("algorithm_ref", "AES-128", "medium", r"\bAES[-_ ]?128\b", "Evaluate upgrading AES-128 to AES-256 for post-quantum Grover margin."),
    ("algorithm_ref", "AES-256", "info", r"\bAES[-_ ]?256\b", "Quantum-safe symmetric cipher; retain."),
    ("tls_config", "Legacy-TLS", "critical", r"\b(?:TLSv1(?:\.0|\.1)?|SSLv[23]|TLS_RSA_)\b", "Disable TLS 1.0/1.1/SSLv3 and RSA key-transport; enforce TLS 1.3."),
    ("tls_config", "TLS-1.3", "info", r"\b(?:TLSv1\.3|TLS_1_3)\b", "Good baseline; prepare hybrid X25519MLKEM768 key exchange."),
]

DEPENDENCY_FILES = {"requirements.txt", "pyproject.toml", "package.json", "package-lock.json", "Pipfile", "poetry.lock"}
CRYPTO_DEPS = ("cryptography", "pycryptodome", "pyopenssl", "liboqs", "node-forge", "crypto-js", "jose", "jsonwebtoken")


@dataclass
class DiscoveryFindingItem:
    relative_path: str
    line_number: int | None
    category: str
    detected_algorithm: str
    severity: str
    redacted_snippet: str
    recommendation: str


@dataclass
class DiscoveryScanResult:
    scan_id: str
    target_path: str
    started_at: datetime
    files_scanned: int
    files_skipped: int
    secrets_redacted_count: int
    errors: list[str] = field(default_factory=list)
    findings: list[DiscoveryFindingItem] = field(default_factory=list)


def _redact_line(line: str) -> tuple[str, bool]:
    """Redact any secret-like tokens from a line before returning it."""
    redacted = False
    out = line.strip()
    for pat in SECRET_PATTERNS:
        if pat.search(out):
            out = pat.sub("[REDACTED_SECRET]", out)
            redacted = True
    if len(out) > 180:
        out = out[:177] + "..."
    return out, redacted


def scan_directory(
    target_dir: str,
    *,
    max_file_size_bytes: int = 2_097_152,
    max_files: int = 2000,
) -> DiscoveryScanResult:
    """Safely scan an explicitly selected directory for cryptographic assets without exposing secrets."""
    root = Path(target_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Target path must be an existing directory: {target_dir}")
    if root == root.parent:
        raise ValueError("Refusing to scan filesystem root directory.")

    files_scanned = 0
    files_skipped = 0
    secrets_redacted = 0
    errors: list[str] = []
    findings: list[DiscoveryFindingItem] = []

    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if files_scanned >= max_files:
            files_skipped += 1
            continue

        try:
            size = path.stat().st_size
        except OSError as exc:
            files_skipped += 1
            errors.append(f"{path.name}: {exc}")
            continue

        if size > max_file_size_bytes or size == 0:
            files_skipped += 1
            continue

        rel = str(path.relative_to(root)).replace("\\", "/")

        if path.suffix.lower() in {".key", ".p12", ".pfx"}:
            secrets_redacted += 1
            findings.append(
                DiscoveryFindingItem(
                    relative_path=rel,
                    line_number=None,
                    category="certificate",
                    detected_algorithm="Private-Key-File",
                    severity="high",
                    redacted_snippet="[REDACTED_PRIVATE_KEY_FILE — content never read]",
                    recommendation="Audit key lifecycle and rotate out of legacy RSA/ECC keys.",
                )
            )
            files_scanned += 1
            continue

        try:
            raw_bytes = path.read_bytes()
        except OSError as exc:
            files_skipped += 1
            errors.append(f"{rel}: {exc}")
            continue

        # Content-aware private key check regardless of extension
        if any(marker in raw_bytes for marker in PRIVATE_KEY_BYTE_MARKERS):
            secrets_redacted += 1
            findings.append(
                DiscoveryFindingItem(
                    relative_path=rel,
                    line_number=None,
                    category="certificate",
                    detected_algorithm="Private-Key-Material",
                    severity="high",
                    redacted_snippet="[REDACTED_PRIVATE_KEY_CONTENT — excluded regardless of extension]",
                    recommendation="Ensure private keys are stored in HSM/KMS and never committed.",
                )
            )
            files_scanned += 1
            continue

        # Content-aware public X.509 certificate check
        if b"-----BEGIN CERTIFICATE-----" in raw_bytes or path.suffix.lower() in {".crt", ".cer"}:
            try:
                parsed = parse_x509_bytes(raw_bytes)
                sev = "critical" if parsed.is_expired else "medium"
                findings.append(
                    DiscoveryFindingItem(
                        relative_path=rel,
                        line_number=None,
                        category="certificate",
                        detected_algorithm=f"X509-{parsed.public_key_algorithm}",
                        severity=sev,
                        redacted_snippet=(
                            f"Subject={parsed.subject} | SigAlg={parsed.signature_algorithm} | "
                            f"DaysLeft={parsed.days_until_expiry}"
                        ),
                        recommendation="Inventory certificate issuer chain and plan PQC certificate migration.",
                    )
                )
            except Exception as exc:
                errors.append(f"{rel}: X.509 parse skipped ({exc})")
            files_scanned += 1
            continue

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            files_skipped += 1
            continue

        files_scanned += 1

        if path.name in DEPENDENCY_FILES:
            for idx, line in enumerate(text.splitlines(), start=1):
                lower = line.lower()
                for dep in CRYPTO_DEPS:
                    if dep in lower:
                        snippet, was_redacted = _redact_line(line)
                        if was_redacted:
                            secrets_redacted += 1
                        findings.append(
                            DiscoveryFindingItem(
                                relative_path=rel,
                                line_number=idx,
                                category="dependency",
                                detected_algorithm=dep,
                                severity="info",
                                redacted_snippet=snippet,
                                recommendation="Check dependency version against OSV/OpenSSF databases.",
                            )
                        )

        for idx, line in enumerate(text.splitlines(), start=1):
            snippet, was_redacted = _redact_line(line)
            if was_redacted:
                secrets_redacted += 1
            for cat, algo_label, sev, pattern, rec in CRYPTO_PATTERNS:
                if re.search(pattern, line):
                    findings.append(
                        DiscoveryFindingItem(
                            relative_path=rel,
                            line_number=idx,
                            category=cat,
                            detected_algorithm=algo_label,
                            severity=sev,
                            redacted_snippet=snippet,
                            recommendation=rec,
                        )
                    )

    return DiscoveryScanResult(
        scan_id=str(uuid.uuid4()),
        target_path=str(root),
        started_at=datetime.now(timezone.utc),
        files_scanned=files_scanned,
        files_skipped=files_skipped,
        secrets_redacted_count=secrets_redacted,
        errors=errors,
        findings=findings,
    )
