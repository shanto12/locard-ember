#!/usr/bin/env python3
"""score.py — score Locard Ember's verdicts against ground-truth labels.

Inputs:
  --dataset     the JSONL dataset (alerts + ground_truth), from data/
  --predictions a JSONL file of verdicts, one per line:
                {"alert_id": ..., "label": ..., "severity": ...,
                 "verification_passed": true/false}
  --trace       (optional) a cost_trace export JSON, for cost-per-alert

Outputs a plain-text report:
  * overall label agreement (accuracy) and per-class precision / recall / F1
  * true-positive recall called out separately (missing real attacks is the
    expensive error in a SOC)
  * severity agreement: exact, and within one step
  * citation discipline: share of verdicts that passed evidence verification
  * cost: total spend, alerts scored, cost per alert (when --trace is given)

Pure stdlib; no models. Run:
    python3 evals/score.py --dataset data/alerts_sample.jsonl \
        --predictions runs/verdicts.jsonl --trace runs/trace.json
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

LABELS = ("true_positive", "false_positive", "benign_positive")
SEVERITIES = ("low", "medium", "high", "critical")


def load_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return precision, recall, f1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--predictions", required=True)
    parser.add_argument("--trace", default=None)
    args = parser.parse_args()

    truth = {row["alert_id"]: row["ground_truth"] for row in load_jsonl(args.dataset)}
    preds = {row["alert_id"]: row for row in load_jsonl(args.predictions)}

    scored_ids = [aid for aid in truth if aid in preds]
    missing = [aid for aid in truth if aid not in preds]

    confusion: dict[str, Counter] = defaultdict(Counter)
    sev_exact = sev_within_one = 0
    verified = 0
    for aid in scored_ids:
        t, p = truth[aid], preds[aid]
        confusion[t["label"]][p["label"]] += 1
        ti, pi = SEVERITIES.index(t["severity"]), SEVERITIES.index(p["severity"])
        sev_exact += ti == pi
        sev_within_one += abs(ti - pi) <= 1
        verified += bool(p.get("verification_passed"))

    n = len(scored_ids)
    correct = sum(confusion[l][l] for l in LABELS)
    print("=" * 68)
    print(f"Locard Ember — eval report  ({n} alerts scored, {len(missing)} missing predictions)")
    print("=" * 68)
    print(f"Label agreement (accuracy): {correct / n:.1%}  ({correct}/{n})" if n else "No scored alerts.")
    print()
    print(f"{'class':<18}{'precision':>10}{'recall':>9}{'F1':>7}{'support':>9}")
    for label in LABELS:
        tp = confusion[label][label]
        fp = sum(confusion[other][label] for other in LABELS if other != label)
        fn = sum(confusion[label][other] for other in LABELS if other != label)
        precision, recall, f1 = prf(tp, fp, fn)
        support = sum(confusion[label].values())
        print(f"{label:<18}{precision:>10.1%}{recall:>9.1%}{f1:>7.2f}{support:>9}")
    print()
    if n:
        print(f"Severity agreement: exact {sev_exact / n:.1%}, within one step {sev_within_one / n:.1%}")
        print(f"Verdicts passing evidence verification: {verified / n:.1%}")
    if args.trace:
        trace = json.loads(Path(args.trace).read_text(encoding="utf-8"))
        total = trace["summary"]["total_usd"]
        calls = trace["summary"]["calls"]
        print(f"API spend: ${total:.4f} across {calls} calls "
              f"-> ${total / n:.5f} per scored alert" if n else f"API spend: ${total:.4f}")
        print(f"Over-tier (200K+) calls in trace: {trace['summary']['over_tier_calls']}")
    if missing:
        print(f"WARNING: {len(missing)} dataset alerts have no prediction (first: {missing[0]})")


if __name__ == "__main__":
    main()
