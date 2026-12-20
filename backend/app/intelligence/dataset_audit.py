"""Dataset suitability audit for Phase 2 explainable AI experiments."""

from pathlib import Path
import sqlite3


def audit_ai_datasets(db: sqlite3.Connection) -> dict[str, object]:
    """Inspect local availability and suitability of Mendeley PQC, CipherBench-PQC, and SQLite measurements."""
    root = Path(__file__).resolve().parents[3]
    mendeley_dir = root / "data" / "raw" / "mendeley_pqc"
    cipherbench_dir = root / "data" / "raw" / "cipherbench_pqc"

    bench_count = db.execute(
        "SELECT COUNT(*) FROM bench_measurements WHERE supported = 1 AND mean_ms IS NOT NULL"
    ).fetchone()[0]

    return {
        "datasets": [
            {
                "name": "Mendeley PQC Comparative Performance Dataset",
                "source": "https://data.mendeley.com/ (DOI: 10.17632/dvwwc65cf5)",
                "local_present": mendeley_dir.exists() and any(mendeley_dir.iterdir()),
                "supports_supervised_learning": True,
                "valid_tasks": ["Execution time regression (mean_ms)", "Size-expansion analysis"],
                "invalid_claims": ["Does NOT label cryptographic security or quantum resistance"],
            },
            {
                "name": "CipherBench-PQC",
                "source": "https://zenodo.org/ (DOI: 10.5281/zenodo.22952070), CC BY 4.0",
                "local_present": cipherbench_dir.exists() and any(cipherbench_dir.iterdir()),
                "supports_supervised_learning": True,
                "valid_tasks": ["Representation-level object classification (10,200 objects + 900 transfer)"],
                "invalid_claims": ["Does NOT prove side-channel safety or algorithm security"],
            },
            {
                "name": "Local Measured Benchmark Records (SQLite Plane 1)",
                "source": "quantumshield.db -> bench_measurements (supported=1)",
                "local_present": bench_count > 0,
                "record_count": int(bench_count),
                "supports_supervised_learning": bench_count >= 12,
                "valid_tasks": [
                    "Latency regression (predict mean_ms from primitive/operation/key_size)",
                    "Outlier/anomaly scoring on measured execution times",
                ],
                "limitations": (
                    "Insufficient measured rows (<12); run Benchmark Laboratory first."
                    if bench_count < 12
                    else "Ready for reproducible baseline regression/anomaly experiments."
                ),
            },
        ]
    }
