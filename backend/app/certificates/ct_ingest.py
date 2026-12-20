"""Controlled Certificate Transparency (CT) log metadata ingestion via crt.sh."""

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import uuid

import httpx

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def validate_domain(domain: str) -> str:
    cleaned = domain.strip().lower()
    if not DOMAIN_RE.match(cleaned):
        raise ValueError(f"Invalid or overly broad domain '{domain}'. Provide a specific FQDN (e.g. example.com).")
    return cleaned


def fetch_ct_records(domain: str, limit: int = 15) -> dict[str, object]:
    """Query crt.sh for a bounded domain slice with rate-limit and offline handling."""
    clean_domain = validate_domain(domain)
    bounded_limit = max(1, min(limit, 25))
    url = f"https://crt.sh/?q={clean_domain}&output=json"
    collected_at = datetime.now(timezone.utc).isoformat()

    try:
        with httpx.Client(timeout=15.0, headers={"User-Agent": "QUANTUMSHIELD-AI/0.2"}) as client:
            resp = client.get(url)
            if resp.status_code == 429:
                return {
                    "source_id": str(uuid.uuid4()),
                    "source_type": "ct_log",
                    "target": clean_domain,
                    "collected_at": collected_at,
                    "status": "rate_limited",
                    "notes": "crt.sh returned HTTP 429; retry later.",
                    "records": [],
                }
            resp.raise_for_status()
            raw_list = resp.json()
    except Exception as exc:
        return {
            "source_id": str(uuid.uuid4()),
            "source_type": "ct_log",
            "target": clean_domain,
            "collected_at": collected_at,
            "status": "unavailable",
            "notes": f"CT query failed safely: {type(exc).__name__}: {exc}",
            "records": [],
        }

    records = []
    for item in raw_list[:bounded_limit]:
        records.append(
            {
                "ct_id": item.get("id"),
                "issuer_name": item.get("issuer_name", "Unknown"),
                "common_name": item.get("common_name", clean_domain),
                "name_value": item.get("name_value", ""),
                "not_before": item.get("not_before", ""),
                "not_after": item.get("not_after", ""),
                "serial_number": str(item.get("serial_number", "")),
            }
        )

    return {
        "source_id": str(uuid.uuid4()),
        "source_type": "ct_log",
        "target": clean_domain,
        "collected_at": collected_at,
        "status": "ok",
        "notes": f"Bounded CT slice ({len(records)} of {len(raw_list)} returned records).",
        "records": records,
    }


def load_ct_sample(sample_path: Path | None = None) -> dict[str, object]:
    """Load controlled local CT sample fixture for offline/reproducible analysis."""
    path = sample_path or Path(__file__).resolve().parents[3] / "data" / "samples" / "ct_sample.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        "source_id": str(uuid.uuid4()),
        "source_type": "ct_sample",
        "target": data.get("domain", "example.org"),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "status": "ok",
        "notes": "Controlled local CT sample dataset.",
        "records": data.get("records", []),
    }
