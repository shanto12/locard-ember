"""ingest — multi-source alert connectors, normalisation, and tier-safe batching.

Locard investigates across SIEM, EDR, identity, and threat-intel sources. This
module is the front door: it loads alerts from each source's export format,
normalises them into the single Locard alert schema the investigator consumes,
strips ground-truth labels (the investigator never sees the answer key),
deduplicates, and batches work so that no single Meta Model API request can
cross the 200K-input-token pricing tier (see cost_trace).

For the hackathon the "connectors" read the synthetic SOC dataset
(data/alerts_sample.jsonl / the full generated set) in exactly the schema a
real Splunk / CrowdStrike / Entra export would be normalised into.

Skeleton: loaders and batching are implemented for the JSONL dataset;
per-vendor raw export parsers are TODO stubs for the build window.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterator

# The investigator's input schema. Ground truth lives under "ground_truth"
# in the dataset and is NEVER part of what this module hands to the model.
ALERT_FIELDS = (
    "alert_id", "ts", "source", "vendor", "title", "host", "user",
    "user_display", "src_ip", "dst_ip", "domain", "process", "auth",
    "network", "threat_intel",
)

SOURCES = ("siem", "edr", "identity", "threat_intel")

# Batching discipline: keep each request comfortably below the 200K input
# token tier. ~4 chars/token heuristic; the system prompt + schema share a
# cached prefix across calls in a batch.
MAX_ALERTS_PER_BATCH = 25
MAX_BATCH_CHARS = 600_000  # ~150K tokens worst case, under the tier with headroom


def load_dataset(path: str | Path) -> list[dict]:
    """Load a JSONL alert dataset (as produced by data/generate_alerts.py)."""
    rows = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def split_alert(row: dict) -> tuple[dict, dict]:
    """Split a dataset row into (investigator_input, ground_truth).

    The investigator input contains only ALERT_FIELDS; ground truth is kept
    aside for evals/score.py. This separation is a hard design rule.
    """
    alert = {k: row.get(k) for k in ALERT_FIELDS}
    return alert, row.get("ground_truth", {})


def fingerprint(alert: dict) -> str:
    """Stable dedupe fingerprint over the alert's identifying content."""
    keys = ("source", "title", "host", "user", "src_ip", "dst_ip", "domain", "ts")
    blob = json.dumps({k: alert.get(k) for k in keys}, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def dedupe(alerts: list[dict]) -> list[dict]:
    """Drop exact-fingerprint duplicates, preserving first-seen order."""
    seen: set[str] = set()
    out = []
    for alert in alerts:
        fp = fingerprint(alert)
        if fp not in seen:
            seen.add(fp)
            out.append(alert)
    return out


def iter_batches(alerts: list[dict]) -> Iterator[list[dict]]:
    """Yield batches that respect both the count and character budgets."""
    batch: list[dict] = []
    chars = 0
    for alert in alerts:
        size = len(json.dumps(alert))
        if batch and (len(batch) >= MAX_ALERTS_PER_BATCH or chars + size > MAX_BATCH_CHARS):
            yield batch
            batch, chars = [], 0
        batch.append(alert)
        chars += size
    if batch:
        yield batch


# -- Per-vendor raw export parsers (build-window TODO) ----------------------

def normalize_splunk_export(row: dict) -> dict:
    """TODO (build window): map a raw Splunk ES notable-event export row into
    the Locard alert schema."""
    raise NotImplementedError("Build window: wire when a real export is used; "
                              "the hackathon run uses the synthetic dataset schema.")


def normalize_crowdstrike_export(row: dict) -> dict:
    """TODO (build window): map a raw CrowdStrike Falcon detection export row
    into the Locard alert schema."""
    raise NotImplementedError("Build window: wire when a real export is used; "
                              "the hackathon run uses the synthetic dataset schema.")


def normalize_entra_export(row: dict) -> dict:
    """TODO (build window): map a raw Microsoft Entra ID Protection risk-event
    export row into the Locard alert schema."""
    raise NotImplementedError("Build window: wire when a real export is used; "
                              "the hackathon run uses the synthetic dataset schema.")
