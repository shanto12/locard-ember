"""pipeline — Locard Ember's end-to-end run: ingest -> investigate -> verify
-> approvals -> audit, with cost_trace wrapped around every model call.

This is the runnable spine the README diagram describes. For each dataset
row it:

  1. splits the row via ingest (the investigator never sees ground truth),
  2. dedupes by ingest.fingerprint (duplicate rows share one investigation;
     the verdict is scored against every row it covers),
  3. scans each alert for prompt-injection attempts embedded in its fields
     (evidence.detect_injection_attempts) and flags hits to the audit log —
     the investigation proceeds on structured signals regardless,
  4. investigates each unique alert through the fleet (fleet.run_fleet):
     N Ember investigator workers under a deterministic coordinator,
     default 1 (serial). Every verdict is verified against the raw alert
     and the tool results it fetched,
  5. enqueues every recommended action into the tiered approval queue —
     Tier 0 auto-executes (bookkeeping only); Tier 1/2 wait for a human,
     and nothing in this runner decides them,
  6. appends every step to the hash-chained audit log and re-verifies the
     chain at the end,
  7. writes the artefacts: verdicts.jsonl (one prediction per dataset row,
     for evals/score.py), investigations.jsonl (full verdicts with cited
     claims, tool calls, and the alert summary — the demo dashboard's
     data), the cost_trace exports (trace.json public shape, trace-full.json
     local full log, trace.csv), the approval queue snapshot, and a run
     summary with the fleet's alerts/minute.

Unverifiable verdicts are never shipped: they are escalated into the queue
as a "manual_review" request (unknown action -> IR_LEAD tier, the queue's
fail-safe default) and scored with verification_passed=false.

Run (offline, stub transport — no API key, no network):
    python3 -m src.pipeline --dataset data/alerts_sample.jsonl \
        --out runs/stub-sample

The real transport (--transport meta) requires META_MODEL_API_KEY in the
environment and is used only once hackathon selection and credits land.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from . import evidence as evidence_mod
from . import fleet as fleet_mod
from . import ingest
from .approvals import ApprovalQueue, ApprovalTier
from .audit_log import AuditLog
from .investigator import (DEFAULT_EFFORT, EFFORT_LEVELS, MetaModelTransport,
                           StubTransport)

# Alert fields the demo surface shows beside each verdict.
_ALERT_SUMMARY_FIELDS = ("alert_id", "ts", "source", "vendor", "title",
                         "host", "user", "src_ip", "dst_ip", "domain")


def run_pipeline(dataset_path: str | Path, out_dir: str | Path, *,
                 transport_factory=None, cap_usd: float = 10.00,
                 workers: int = 1, effort: str = DEFAULT_EFFORT,
                 trace_mode: str = "full") -> dict:
    """Run the full pipeline over a dataset; return (and write) the summary."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if transport_factory is None:
        transport_factory = StubTransport

    rows = ingest.load_dataset(dataset_path)

    # Split + group by dedupe fingerprint: one investigation per unique alert.
    groups: dict[str, dict] = {}
    order: list[str] = []
    for row in rows:
        alert, _truth = ingest.split_alert(row)
        fp = ingest.fingerprint(alert)
        if fp not in groups:
            groups[fp] = {"alert": alert, "row_ids": []}
            order.append(fp)
        groups[fp]["row_ids"].append(row["alert_id"])
    unique_alerts = [groups[fp]["alert"] for fp in order]

    # Injection scan up front: flagged in the audit log per alert below.
    injection_flags = {
        alert["alert_id"]: evidence_mod.detect_injection_attempts(alert)
        for alert in unique_alerts
    }

    # Investigation phase: the fleet (workers=1 is the serial pass).
    outcome = fleet_mod.run_fleet(
        unique_alerts, workers=workers, transport_factory=transport_factory,
        cap_usd=cap_usd, trace_mode=trace_mode, effort=effort,
    )
    trace = outcome.trace
    results_by_id = {alert["alert_id"]: result
                     for alert, result in zip(unique_alerts, outcome.results)}

    # Fresh artefacts per run: the audit chain must describe THIS run only.
    audit_path = out / "audit.jsonl"
    if audit_path.exists():
        audit_path.unlink()
    audit = AuditLog(audit_path)
    audit.append("run_started", {
        "dataset": str(dataset_path), "rows": len(rows),
        "unique_alerts": len(unique_alerts),
        "transport": transport_factory.name,
        "workers": workers, "effort": effort,
    })

    queue = ApprovalQueue()
    predictions: dict[str, dict] = {}
    investigations: list[dict] = []

    stats = Counter()
    total_verifications = 0
    failed_verifications = 0

    for alert in unique_alerts:
        alert_id = alert["alert_id"]
        result = results_by_id[alert_id]
        flags = injection_flags[alert_id]
        if flags:
            stats["injections_flagged"] += 1
            audit.append("prompt_injection_flagged", {
                "alert_id": alert_id,
                "hits": [{"field": h["field"], "pattern": h["pattern"]} for h in flags],
            })
        audit.append("investigation_started", {"alert_id": alert_id})
        stats["investigated"] += 1
        total_verifications += result.verifications
        failed_verifications += result.failed_verifications
        if result.tool_calls_made:
            audit.append("tool_evidence_fetched", {
                "alert_id": alert_id,
                "tools": [c["name"] for c in result.tool_calls_made],
            })

        verdict = result.verdict
        if verdict is not None:
            audit.append("verdict_issued", {
                "alert_id": alert_id, "label": verdict["label"],
                "severity": verdict["severity"], "attempts": result.attempts,
            })
        if result.status == "verified":
            stats["verified"] += 1
            audit.append("evidence_verified", {
                "alert_id": alert_id,
                "claims_checked": result.verification.checked,
            })
            for action in verdict.get("recommended_actions", []):
                req = queue.enqueue(alert_id=alert_id, action=action["action"],
                                    reason=action.get("reason", ""))
                audit.append("action_proposed", {
                    "alert_id": alert_id, "request_id": req.request_id,
                    "action": req.action, "tier": int(req.tier),
                })
                if req.tier == ApprovalTier.AUTO:
                    queue.mark_executed(req.request_id)
                    audit.append("action_executed", {
                        "alert_id": alert_id, "request_id": req.request_id,
                        "action": req.action, "decided_by": req.decided_by,
                    })
        else:
            stats["unverifiable"] += 1
            reasons = (result.verification.reasons() if result.verification
                       else [result.parse_error or "no verdict produced"])
            audit.append("evidence_rejected", {"alert_id": alert_id, "reasons": reasons})
            req = queue.enqueue(alert_id=alert_id, action="manual_review",
                                reason="Verdict unverifiable after retry — human review required")
            audit.append("escalated_unverifiable", {
                "alert_id": alert_id, "request_id": req.request_id,
                "tier": int(req.tier),
            })

        investigations.append({
            "alert_id": alert_id,
            "alert": {k: alert.get(k) for k in _ALERT_SUMMARY_FIELDS},
            "status": result.status,
            "attempts": result.attempts,
            "effort_final": result.effort_final,
            "verdict": verdict,
            "tool_calls": result.tool_calls_made,
            "injection_flags": flags,
        })

        # One prediction per dataset row this investigation covers.
        for row_id in groups[ingest.fingerprint(alert)]["row_ids"]:
            predictions[row_id] = {
                "alert_id": row_id,
                "label": verdict["label"] if verdict else "false_positive",
                "severity": verdict["severity"] if verdict else "low",
                "verification_passed": result.status == "verified",
            }

    audit.append("run_completed", {
        "investigated": stats["investigated"], "verified": stats["verified"],
        "unverifiable": stats["unverifiable"],
        "injections_flagged": stats["injections_flagged"],
    })
    chain_ok, first_bad = AuditLog.verify(audit_path)

    with (out / "verdicts.jsonl").open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(predictions[row["alert_id"]], sort_keys=True) + "\n")
    with (out / "investigations.jsonl").open("w", encoding="utf-8") as fh:
        for record in investigations:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    trace_path = trace.export(out / "trace.json")
    trace_full_path = trace.export(out / "trace-full.json", include_content=True)
    trace_csv_path = trace.export_csv(out / "trace.csv")
    queue.snapshot(out / "approvals.json")

    tier_counts = Counter(int(r.tier) for r in queue.requests)
    status_counts = Counter(r.status for r in queue.requests)
    summary = {
        "dataset": str(dataset_path),
        "transport": transport_factory.name,
        "rows_total": len(rows),
        "unique_alerts_investigated": stats["investigated"],
        "duplicate_rows_covered": len(rows) - len(unique_alerts),
        "verdicts_verified": stats["verified"],
        "verdicts_unverifiable": stats["unverifiable"],
        "verifications_total": total_verifications,
        "verifications_failed": failed_verifications,
        "verifier_bounce_rate": (round(failed_verifications / total_verifications, 4)
                                 if total_verifications else 0.0),
        "tool_calls_total": sum(len(r.tool_calls_made) for r in outcome.results),
        "injections_flagged": stats["injections_flagged"],
        "fleet": {
            "workers": outcome.workers,
            "seconds": round(outcome.seconds, 3),
            "alerts_per_minute": outcome.alerts_per_minute,
        },
        "effort": effort,
        "approval_requests": len(queue.requests),
        "approvals_by_tier": {str(k): v for k, v in sorted(tier_counts.items())},
        "approvals_by_status": dict(status_counts),
        "audit_entries": sum(1 for _ in audit_path.open(encoding="utf-8")),
        "audit_chain_ok": chain_ok,
        "audit_first_bad_seq": first_bad,
        "cost": trace.summary(),
        "artefacts": {
            "verdicts": str(out / "verdicts.jsonl"),
            "investigations": str(out / "investigations.jsonl"),
            "trace": str(trace_path),
            "trace_full": str(trace_full_path),
            "trace_csv": str(trace_csv_path),
            "approvals": str(out / "approvals.json"),
            "audit_log": str(audit_path),
        },
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", default="data/alerts_sample.jsonl")
    parser.add_argument("--out", default="runs/stub-sample")
    parser.add_argument("--transport", choices=("stub", "meta"), default="stub",
                        help="'meta' uses the real Meta Model API (needs META_MODEL_API_KEY)")
    parser.add_argument("--cap-usd", type=float, default=10.00)
    parser.add_argument("--workers", type=int, default=1,
                        help="parallel investigator workers (fleet); 1 = serial")
    parser.add_argument("--effort", choices=EFFORT_LEVELS, default=DEFAULT_EFFORT,
                        help="reasoning effort for the bulk pass (retries escalate one level)")
    parser.add_argument("--trace-mode", choices=("full", "hash"), default="full",
                        help="'full' keeps prompts+responses in trace-full.json; 'hash' keeps hashes only")
    args = parser.parse_args()

    factory = StubTransport if args.transport == "stub" else MetaModelTransport
    summary = run_pipeline(args.dataset, args.out, transport_factory=factory,
                           cap_usd=args.cap_usd, workers=args.workers,
                           effort=args.effort, trace_mode=args.trace_mode)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
