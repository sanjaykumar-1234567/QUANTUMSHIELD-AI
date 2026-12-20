"""OSV.dev and OpenSSF Malicious Packages intelligence client with caching and rate-limit safety."""

from datetime import datetime, timezone
import json
from pathlib import Path
import time

import httpx

_CACHE: dict[tuple[str, str, str | None], tuple[float, dict[str, object]]] = {}
_CACHE_TTL_SECONDS = 300.0


def _load_local_openssf_sample() -> dict[str, list[dict[str, object]]]:
    """Load local OpenSSF/OSV sample records indexed by lowercase package name."""
    sample_path = Path(__file__).resolve().parents[3] / "data" / "samples" / "osv_sample.json"
    if not sample_path.exists():
        return {}
    index: dict[str, list[dict[str, object]]] = {}
    try:
        items = json.loads(sample_path.read_text(encoding="utf-8"))
        for item in items:
            for aff in item.get("affected", []):
                pkg = aff.get("package", {}).get("name", "").lower()
                if pkg:
                    index.setdefault(pkg, []).append(item)
    except Exception:
        return {}
    return index


def query_package_integrity(ecosystem: str, package_name: str, version: str | None = None) -> dict[str, object]:
    """Query OSV.dev and separate MAL-* (OpenSSF Malicious Packages) from standard CVEs/GHSAs."""
    cache_key = (ecosystem, package_name.lower(), version)
    now_mono = time.monotonic()
    if cache_key in _CACHE:
        ts, cached = _CACHE[cache_key]
        if now_mono - ts < _CACHE_TTL_SECONDS:
            return cached

    queried_at = datetime.now(timezone.utc).isoformat()
    payload: dict[str, object] = {"package": {"name": package_name, "ecosystem": ecosystem}}
    if version:
        payload["version"] = version

    vulnerabilities: list[dict[str, object]] = []
    malicious_records: list[dict[str, object]] = []
    scan_status = "ok"
    notes: str | None = None

    try:
        with httpx.Client(timeout=10.0, headers={"User-Agent": "QUANTUMSHIELD-AI/0.2"}) as client:
            resp = client.post("https://api.osv.dev/v1/query", json=payload)
            if resp.status_code == 429:
                scan_status = "rate_limited"
                notes = "OSV.dev returned HTTP 429; try again shortly."
            else:
                resp.raise_for_status()
                vulns = resp.json().get("vulns", [])
                for v in vulns:
                    vid = str(v.get("id", ""))
                    fixed_versions: list[str] = []
                    affected_versions: list[str] = []
                    for aff in v.get("affected", []):
                        for rng in aff.get("ranges", []):
                            for ev in rng.get("events", []):
                                if "fixed" in ev:
                                    fixed_versions.append(str(ev["fixed"]))
                                if "introduced" in ev:
                                    affected_versions.append(f">={ev['introduced']}")

                    sev_list = v.get("severity", [])
                    sev_str = sev_list[0].get("score") if sev_list and isinstance(sev_list[0], dict) else None
                    refs = [r.get("url") for r in v.get("references", []) if isinstance(r, dict) and r.get("url")][:5]

                    record = {
                        "vuln_id": vid,
                        "summary": v.get("summary") or v.get("details", "")[:180] or "No summary provided",
                        "severity": sev_str,
                        "affected_versions": ", ".join(affected_versions) or version or "unspecified",
                        "fixed_versions": ", ".join(fixed_versions) or None,
                        "references": refs,
                    }
                    # Strictly separate confirmed OpenSSF MAL-* malicious packages from standard vulnerabilities
                    if vid.startswith("MAL-"):
                        malicious_records.append(record)
                    else:
                        vulnerabilities.append(record)
    except Exception as exc:
        scan_status = "offline_or_error"
        notes = f"OSV.dev unreachable: {type(exc).__name__}: {exc}"

    # Check local OpenSSF sample fixture as well
    local_idx = _load_local_openssf_sample()
    for item in local_idx.get(package_name.lower(), []):
        vid = str(item.get("id", ""))
        if vid.startswith("MAL-") and not any(m["vuln_id"] == vid for m in malicious_records):
            malicious_records.append(
                {
                    "vuln_id": vid,
                    "summary": item.get("summary", "Local OpenSSF sample record"),
                    "severity": "CRITICAL",
                    "affected_versions": version or "sample",
                    "fixed_versions": None,
                    "references": ["https://github.com/ossf/malicious-packages"],
                }
            )

    result = {
        "ecosystem": ecosystem,
        "package_name": package_name,
        "version": version,
        "queried_at": queried_at,
        "scan_status": scan_status,
        "notes": notes,
        "vulnerabilities": vulnerabilities,
        "malicious_packages": malicious_records,
    }
    _CACHE[cache_key] = (now_mono, result)
    return result
