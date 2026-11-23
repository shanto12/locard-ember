# Locard Ember — Day 1 Status (Mon Nov 23, 2026)

Selection status: application still **Pending** on Cerebral Valley. No API key,
no credits — so today was the full offline build: everything that does not
need the real Meta Model API is now finished and proven end to end in stub
mode. **No real API call was made, no account created, no GitHub repo
created or pushed.**

## Completed today

- **Transport layer** (`src/investigator.py`): the investigator now calls the
  model through a clean `Transport` interface (`complete(system, user) ->
  TransportResult` with token usage). Two implementations:
  - `MetaModelTransport` — the real Meta Model API client (stdlib urllib,
    Chat Completions shape, key from `META_MODEL_API_KEY` env only). It
    raises immediately when no key is configured; it has **not** been called.
  - `StubTransport` — deterministic, offline, no model and no network. It
    parses the alert back out of the prompt and derives a plausible
    structured verdict from the alert's own fields with fixed signal rules
    (intel verdicts, authorisation records, process signing, auth counters),
    citing values verbatim. Token usage is estimated (~4 chars/token, system
    prompt counted as cached input) so `cost_trace` behaves exactly as it
    will against the real API.
- **Investigation loop** (`investigator.investigate`): prompt → transport →
  `cost_trace.log_call` (every call, purposes `investigate` /
  `retry_after_bounce`) → `parse_verdict` → `evidence.verify_verdict`. A
  bounced verdict gets one retry with the verifier's reasons appended; a
  verdict that still fails returns `unverifiable` and is never shipped.
- **Pipeline runner** (`src/pipeline.py`, new): ingest → split (ground truth
  never reaches the investigator) → dedupe by fingerprint → investigate →
  enqueue every recommended action into the tiered approval queue → append
  every step to the hash-chained audit log → write `verdicts.jsonl`,
  `trace.json`, `approvals.json`, `summary.json`. Tier 0 actions execute
  (bookkeeping only); Tier 1/2 stay `pending` — the runner decides nothing
  for humans. Unverifiable verdicts escalate as a `manual_review` request
  (unknown action → Tier 2 fail-safe).
- The pre-existing modules (`ingest`, `evidence`, `approvals`, `audit_log`,
  `cost_trace`, `evals/score.py`) needed no fixes — they ran as designed.
  The per-vendor raw-export normalisers in `ingest.py` remain documented
  stubs by design; the hackathon run uses the normalised dataset schema.

## Stub-run results — `runs/stub-sample/` (200-row sample, seed 42)

| Measure | Observed |
|---|---|
| Rows / unique alerts investigated | 200 / 200 (0 duplicates) |
| Verdicts verified / unverifiable | 200 / 0 |
| Verifier bounce rate | 0.0% (0 of 200 verifications failed) |
| Approval requests | 265 — Tier 0: 142 (all executed), Tier 1: 100 (pending), Tier 2: 23 (pending) |
| Destructive actions executed without a human | 0 |
| Audit log | 1,009 entries; chain re-verifies OK |
| Model calls (all stub) | 200 |
| Simulated spend | **$0.0239 total** — $0.00012/alert; 99,333 input tokens (60,800 cached), 39,599 output; 0 over-tier (200K+) calls; $9.9761 of the $10 cap remaining |

**Eval (stub mode)** — `evals/score.py` on the run's verdicts vs ground truth:
label agreement **100.0%** (200/200), per-class precision/recall/F1 all 1.00
(TP support 77, FP 76, BP 47), severity agreement exact 100.0%, verdicts
passing evidence verification 100.0%.

> **Read this honestly:** the stub's rules key on the same clean signals the
> synthetic generator encodes, so 100% measures the *stub's rules on
> synthetic data*, not Muse Ember. It proves the pipeline, verifier,
> approvals, audit and scoring machinery work — it says nothing yet about
> the real model's accuracy. The README's ≥90% target will be measured on
> the live Ember run, and the bounce rate against the real model is expected
> to be non-zero (that is what the retry path is for). A second identical
> run reproduced the verdicts and simulated cost exactly (deterministic).

## Machinery checks run today (all passed)

- **Bounce → retry:** a test transport returning one invented citation value
  was bounced by the verifier, retried with the reasons appended, and
  verified on attempt 2; both calls appear in the trace with the right
  purposes.
- **Unverifiable path:** a transport that always cites a nonexistent field
  ends `unverifiable` after 2 attempts with reasons recorded — never shipped.
- **200K tier guard:** `compute_cost_usd(250_000 in, 1_000 out)` flags
  `over_tier` and prices at exactly 3× standard rates ($0.0765).
- **Trace export/load round-trip:** cumulative spend survives export →
  reload unchanged.
- **Audit tamper evidence:** flipping one entry in a copy of the run's log
  makes `AuditLog.verify` fail at that entry (seq 11); the original verifies.
- **No-key guard:** `MetaModelTransport` refuses to construct without
  `META_MODEL_API_KEY` — no network call is possible by accident.

## Blocked on the real API key / selection (nothing else)

1. **Selection + Official Rules acceptance** — application pending since
   Nov 19; rules must be read and accepted when published/selected.
2. **Meta Model API key + $10 credits** — then, in order: one-call smoke
   test through `cost_trace`; confirm prompt-caching behaviour and the real
   usage fields the API returns (the transport's usage parsing may need a
   field-name adjustment on first contact); confirm the trace export shape
   against the submission's prompt/token trace requirement.
3. **Live runs** — 200-row Ember run + eyeball 20 verdicts (Nov 24
   checklist), then the 5,000-row headline run inside the $10 cap.
4. **Submission artefacts** — public GitHub repo, 3-minute demo video,
   final trace export; submit by **Dec 2, 9:00 PM ET** (aim Dec 1).

## How to reproduce today's run

```bash
python3 -m src.pipeline --dataset data/alerts_sample.jsonl --out runs/stub-sample
python3 evals/score.py --dataset data/alerts_sample.jsonl \
    --predictions runs/stub-sample/verdicts.jsonl --trace runs/stub-sample/trace.json
```
