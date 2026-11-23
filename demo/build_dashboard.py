#!/usr/bin/env python3
"""build_dashboard.py — bundle a Locard Ember run into the demo dashboard.

Reads a run directory's artefacts (summary.json, investigations.jsonl,
approvals.json, trace.json, audit.jsonl — as written by src/pipeline.py)
and injects them into demo/template.html, producing ONE self-contained
HTML page: no external assets, no network, works from a file:// open.

The dashboard replays the frozen run: alert queue with verdicts and
citations, a spend ticker over the trace, the approval queue, and an
audit-chain re-verification that runs in the page (plus a tamper demo).
It works for the stub run today and the real headline run later — point
--run at either.

Usage:
    python3 demo/build_dashboard.py --run runs/stub-improved \
        --out demo/dashboard.html
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

# Trace fields the dashboard needs; prompt/response text and hashes are
# deliberately NOT bundled (the public trace keeps content out by default,
# and the demo page inherits that discipline).
_TRACE_CALL_FIELDS = (
    "seq", "ts", "purpose", "effort", "input_tokens", "cached_input_tokens",
    "output_tokens", "reasoning_tokens", "cost_usd", "cumulative_usd",
    "over_tier", "over_cap",
)


def _load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def bundle(run_dir: Path) -> dict:
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    investigations = _load_jsonl(run_dir / "investigations.jsonl")
    approvals = json.loads((run_dir / "approvals.json").read_text(encoding="utf-8"))
    trace = json.loads((run_dir / "trace.json").read_text(encoding="utf-8"))
    audit = _load_jsonl(run_dir / "audit.jsonl")
    return {
        "summary": summary,
        "investigations": investigations,
        "approvals": approvals,
        "trace": {
            "summary": trace["summary"],
            "calls": [{k: call.get(k) for k in _TRACE_CALL_FIELDS} for call in trace["calls"]],
        },
        "audit": audit,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, help="run directory (pipeline --out)")
    parser.add_argument("--template", default=str(Path(__file__).with_name("template.html")))
    parser.add_argument("--out", default=str(Path(__file__).with_name("dashboard.html")))
    args = parser.parse_args()

    run_dir = Path(args.run)
    data = bundle(run_dir)
    template = Path(args.template).read_text(encoding="utf-8")
    if "__RUN_DATA__" not in template:
        raise SystemExit("template is missing the __RUN_DATA__ placeholder")
    # "</" must never appear raw inside a <script> block.
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    html = template.replace("__RUN_DATA__", payload)
    out = Path(args.out)
    out.write_text(html, encoding="utf-8")
    print(f"Wrote {out} ({out.stat().st_size / 1024:.0f} KiB) from {run_dir}: "
          f"{len(data['investigations'])} investigations, "
          f"{len(data['trace']['calls'])} traced calls, "
          f"{len(data['audit'])} audit entries, "
          f"{len(data['approvals'])} approval requests")


if __name__ == "__main__":
    main()
