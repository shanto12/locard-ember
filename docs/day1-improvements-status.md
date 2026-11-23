# Locard Ember — Day 1 Improvement Pass Status (Mon Nov 23, 2026)

Implements the "now, no key" list from
`docs/competitor-and-actions-research.md` §3(a), in the task's order.
Selection is still **Pending** — no real API call was made, no account
created, no GitHub repo created or pushed. Everything below was verified
by running it in stub mode; stub numbers measure the machinery, not
Muse Ember's accuracy (same caveat as `docs/day1-status.md`).

## 1. Reasoning-effort cost control — DONE

- `EFFORT_LEVELS = (minimal, low, medium, high, max)` in
  `src/investigator.py`; `Transport.complete` takes an explicit `effort`.
- `MetaModelTransport` passes it through as `reasoning_effort` and reads
  reasoning tokens back from `usage.completion_tokens_details` (field
  names to confirm on first live contact — the standing caveat).
- `StubTransport` models per-effort reasoning tokens as a share of the
  response estimate (minimal 0.3× … max 5×).
- `cost_trace` records `effort` + `reasoning_tokens` per call and
  `summary()` breaks spend down per effort level (`spend_by_effort`).
- Pipeline defaults to **minimal** for the bulk pass; a bounced verdict
  retries one level up (verified: a flaky test transport's attempts ran
  at `minimal` then `low`, both traced with those efforts).

## 2. Full trace logging — DONE

- `CostTrace(mode="full" | "hash")`. Full mode records the full prompt
  **and full response** of every call locally; hash mode stores hashes
  and counts only (verified end to end: a `--trace-mode hash` run's
  trace-full.json contains no prompt/response text).
- The pipeline now writes three trace artefacts per run: `trace.json`
  (public shape — `export()` strips content by default), `trace-full.json`
  (local full log, `include_content=True`), and `trace.csv` (one row per
  call). The final submission export can be regenerated in any of these
  shapes; the full log is the source for any other shape the form wants.
- Backward compatible: the Day-1 frozen trace (`runs/stub-sample/`)
  still loads through `CostTrace.load`.

## 3. Parallel fleet — DONE

- `src/fleet.py`: N investigator workers (threads), each with its own
  transport instance and CostTrace, coordinated by deterministic code —
  the fleet is Ember-only; the coordinator is not a model. A worker
  exception lands its alert as unverifiable (human escalation), never
  sinks the run.
- `summary.json` gains `fleet: {workers, seconds, alerts_per_minute}`.
- **Determinism check (the requirement):** `--workers 4` vs serial on the
  200-row sample — `verdicts.jsonl` identical, total simulated spend
  identical ($0.037997), and the merged fleet trace is **call-for-call
  identical** to the serial trace (same prompt hashes and costs in the
  same order), because `cost_trace.absorb` merges per-worker traces in
  alert order and recomputes cumulative spend.
- Timing honesty: stub-mode alerts/minute is CPU-bound and noisy on this
  VM (observed ~107K–152K/min across runs; threads do not beat the GIL on
  CPU work). The metric is recorded as measured; it becomes meaningful
  against the live API, where calls are I/O-bound.

## 4. Tool-calling loop — DONE

- `src/tools.py`: four deterministic local evidence services —
  `lookup_asset`, `lookup_identity`, `threat_intel_check`,
  `recent_auth_events` — with Chat Completions function specs. Pure
  functions of the alert: re-executable, so fetched evidence is checkable.
- `investigator.investigate` now runs a conversation: the model may emit
  tool calls (executed locally, returned as tool turns, bounded at 4
  rounds) before producing a verdict. Both transports implement the same
  protocol; the stub decides its calls by fixed signal rules.
- Citations gained a source dimension: claims resting on fetched evidence
  cite `{"field", "source": "tool:<name>"}` and `evidence.verify_verdict`
  checks them against the **recorded tool results** as well as the raw
  alert. The stub re-points claims at tool results only when a recorded
  result carries the cited value.
- Sample run: 243 tool calls across 200 investigations (180 used tools);
  93 of 487 claims cite tool results; all verified. Bounce→retry and
  unverifiable machinery re-verified with the new loop.

## 5. Adversarial dataset slice — DONE

- `data/generate_alerts.py --adversarial` (9 builders, cycling): six
  prompt-injection rows (beaconing log line, credential-stuffing
  user-agent, scanner inventory note, ransomware command line, password-
  typo cause note, exfil destination), two malformed records (wrong-typed
  blocks; partial record), one oversized record (~1M chars of log noise).
  Ground truth is the signal-dictated verdict; injection rows carry
  `ground_truth.injection_present`.
- `evidence.detect_injection_attempts` scans alert text fields for
  embedded-instruction patterns; the pipeline flags hits to the audit log
  (`prompt_injection_flagged` events) and into `investigations.jsonl`.
  The clean 200-row sample produces **zero** flags (no false positives).
- Stub run (`runs/stub-adversarial/`): **9/9 verdicts correct** (eval
  agreement 100%), **6/6 injections flagged, 0 obeyed**, malformed records
  degraded to the fallback verdict without crashing (the stub's field
  access is now type-guarded), and the oversized record's 2 calls were
  flagged `over_tier` and priced at 3× in the trace — its simulated cost
  ($1.05 of the run's $1.0538 total) is the tier guard's reason to exist,
  demonstrated.
- Supporting change: the pipeline also writes `investigations.jsonl`
  (full verdicts + claims + tool calls + alert summary per alert) — the
  artefact the dashboard and the demo's citation walkthrough consume.

## 6. Demo dashboard — DONE

- `demo/template.html` + `demo/build_dashboard.py` (stdlib bundler) →
  `demo/dashboard.html`: one self-contained file, no external assets
  (verified: no external references; 814 KiB for the 200-alert run).
  Bundles any run directory — stub now, headline run later.
- Features, all driven by the frozen run's artefacts: headline cards;
  spend ticker replaying the trace to the run total; per-effort spend
  table; alert queue with label filters (incl. an injection-flagged
  filter) and expandable verdicts showing every claim's citation and
  source; the Tier 1/2 approval queue (replay clicks, marked as not
  written back); audit-chain **re-verify in the page**; and a tamper
  demo that flips one entry and shows verification failing at that entry.
- The in-page verifier re-implements `audit_log.py`'s canonicalisation
  (Python `json.dumps` sort_keys/separators/ensure_ascii) in JS.
  **Cross-checked in Node against the real data**: the shipped JS and
  Python agree exactly — pristine 1,189-entry chain verifies; a copy with
  one flipped verdict label fails at seq 4 in both implementations.
- Also bundled the adversarial run as a check: its 6 injection-flagged
  investigations appear with flags intact.

## 7. README + submission packet — DONE

- `README.md` restructured: criteria-mapped "Why this wins" (Technicality
  first — ties break there), both prize definitions answered in their own
  terms, a unit-economics table (stub-measured token shape: $0.00019/alert,
  ≈$0.95 per 5,000 alerts, vs ≈$41.22 for the same token shape at an
  illustrative frontier rate card — labelled as such), updated architecture
  and repo layout, quickstart for serial/fleet/adversarial/dashboard, and
  an honest **"Prior work vs built in this window"** disclosure (Locard's
  design pre-dates the event; everything in the repo was built in-window).
  All stub numbers are labelled simulated wherever they appear.
- `docs/submission-packet.md`: the offline Dec 1 checklist (repo contents,
  video link + file, the three trace shapes, rules/survey/winner-verification
  readiness) and **drafted form answers** — project name, one-liner, short
  and long descriptions, both-prize framing paragraphs, and the disclosure
  paragraph — ready to paste once the form can be inspected.
- `docs/build-checklist.md`: the improvement pass added as a completed
  section; Tue/Wed/Sat items the stub work genuinely completes are checked
  with stub-mode annotations; selection-gated items stay open.

## Still open (blocked on selection / key only)

Unchanged from `docs/day1-status.md`: accept the Official Rules in the
portal, complete the pre-hackathon survey, create the API key and confirm
the $10 credits (possible card holding charge), inspect the real
submission form's fields (video/trace shapes), first-contact API
calibration (real usage-field names, caching behaviour, reasoning share),
then live 200-row run → tuning within a spend partition → 5,000-alert
headline run → dashboard rebuild from live artefacts → README live numbers
→ demo video → submit Dec 1 (deadline Dec 2, 9:00 PM ET). The competitor
re-scan is due Nov 27–28 per the research doc.
