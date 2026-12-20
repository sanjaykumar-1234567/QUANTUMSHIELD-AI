# Certificate Analysis & CT Intelligence — QUANTUMSHIELD AI

## 1. X.509 Certificate Parsing (`backend/app/certificates/parser.py`)
- Uses `cryptography.x509` to parse PEM and DER public certificates.
- **Extracted Fields:** Subject, Issuer, Serial Number, `not_before`, `not_after`, Signature Algorithm OID, Public-Key Algorithm & Bit Length, Key Usage, Extended Key Usage, Subject Alternative Names (SANs), `is_self_signed`, `is_expired`, `days_until_expiry`, SHA-256 fingerprint.
- **Security Warnings:** Flags expired certs, certs expiring within 30 days, self-signed certs, weak signature hashes (`SHA-1`/`MD5`), RSA `< 2048` bits, and Shor-vulnerable classical public keys.
- **Private-Key Exclusion:** Refuses any input containing `PRIVATE KEY-----` or `OPENSSH PRIVATE KEY`.

## 2. Controlled Certificate Transparency Ingestion (`backend/app/certificates/ct_ingest.py`)
- Queries `https://crt.sh/?q=<fqdn>&output=json` with strict FQDN validation (rejects wildcards/broad patterns), a 25-record cap, 15s timeout, and HTTP 429 rate-limit handling.
- Includes a local offline sample fixture (`data/samples/ct_sample.json`) via `POST /api/v1/certificates/ct-sample`.
