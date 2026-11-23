# Locard Ember — Course-Check Implementation (Mon Nov 23, 2026)

Implements the no-API-key items from `docs/course-check-2026-11-23.md`
(§4 changes 1, 3, 4 and the §2.2.1 sequencing pull-forward), in the
task's priority order. Everything was verified in **stub mode** — no real
API call was made; there is still no key. Local project only: the GitHub
repo and Cloudflare were not touched, and `demo/dashboard.html` was NOT
rebuilt (measured only, per instructions).

---

## 1. Dataset hardening — DONE

### Freeze
- `data/generate_alerts.py` is **frozen** as of this pass and was not
  edited (SHA-256 before and after:
  `5ed3f5b35fc7937fdcf8d36a87deb43198fb24028f60e97ff25ea44ce694dd04`).
  Freeze terms, dataset inventory, and slice definitions are documented
  in **`data/README.md`**. Verified at the freeze point: the stored
  sample (seed 42) and adversarial slice (seed 123) regenerate
  byte-identically from the frozen file.

### Held-out slice — `data/generate_heldout.py` → `data/alerts_heldout.jsonl`
- **202 rows, new seed 2027**, logic in a new module (the frozen
  generator is imported only where a variant derives from a frozen
  scenario). Ground truth is tagged `slice: "heldout"` + `variant`.
- Composition: **96 conflicting-intel / overlapping-signals** (8 builders
  × 12 — e.g. stuffing volume from the corporate VPN egress with clean
  intel; a genuine change ticket used 10 hours outside its window; a
  travel record contradicted by a new MFA device + forwarding rule),
  **96 threshold-adjacent** (8 × 12 — 34–39 failed logins then success,
  85 MB exfil, 850 TXT queries, 120–170 dormant days, throttled
  ransomware rename rate), **10 missing-evidence** (5 frozen scenarios ×
  2 with one block deleted — intel block, sign-in list, process block,
  inventory note, cause/device fields; `missing_blocks` recorded;
  10/202 ≈ 5%).
- Label distribution: 138 true / 40 false / 24 benign positives. The
  variant design skews malicious (most twists are attacks with a benign
  cover signal); it is a hard slice, always reported separately.

### Hand-written slice — `data/handwritten_alerts.py` → `data/alerts_handwritten.jsonl`
- **30 alerts written out individually** — no templating, no RNG —
  derived from public incident patterns: MFA fatigue, device-code
  phishing, malicious OAuth consent, AiTM session proxying, help-desk
  social engineering, Kerberoasting, cryptomining, remote-access scam,
  fake coding-test repo, DLL sideloading, IMDS credential theft, BEC
  invoice fraud, low-and-slow password spray, golden-ticket forgery,
  WMI lateral movement, guest-account mass download, plus blocked-probe
  noise, a wrong-week pentest, a backup retry storm, a break-glass
  logon, a red-team toolkit, and a VPN-egress-relocation false alarm.
  Tagged `slice: "handwritten"`. Labels: 16 true / 7 false / 7 benign.

### Scorer wiring — `evals/score.py`
- Rows are grouped by slice (`ground_truth.slice`, else the adversarial
  marker, else `main`). A multi-slice dataset now prints an ALL SLICES
  block followed by one block per slice (agreement, per-class P/R/F1,
  severity, verification share); a single-slice dataset is headed with
  its slice name. Verified: sample + held-out + hand-written combined
  report shows all four sections; each new dataset reports under its own
  slice name.

---

## 2. Live-path correctness pass — DONE

### Strict structured output (`src/investigator.py`)
- `VERDICT_JSON_SCHEMA`: a strict-subset JSON Schema for verdicts —
  root object, **every property required, `additionalProperties: false`
  at every level** (machine-checked by a recursive audit in the unit
  suite). Citation `source` is required-but-nullable (null = alert
  field); citation `value` is an `anyOf` of scalar / string-array types.
- `MetaModelTransport.complete` sends it as
  `response_format: {type: "json_schema", json_schema: {name:
  "locard_verdict", strict: true, schema: …}}` whenever a schema is
  supplied; `investigate()` supplies it on every call. The deterministic
  verifier remains the second guarantee. (Tool function specs were
  deliberately NOT set `strict`: function-strict requires all parameters
  required, and `lookup_asset`'s host/ip are genuinely alternative —
  the compensating control is argument validation, below.)
- Side fix in `src/evidence.py`: citation `source: null` (which strict
  responses will carry for alert citations) is normalised instead of
  crashing the verifier's `startswith` check.

### Tool-call argument validation (`src/tools.py`, `src/evidence.py`, `src/investigator.py`)
- `tools.validate_tool_call(name, arguments)` — schema-driven: unknown
  tool, non-object arguments, missing required argument, undeclared
  argument, wrong argument type. Pure and deterministic.
- `investigate()` validates **before execution**: an invalid call is
  never run; the model receives the problems as the tool result and the
  error is recorded on the result (`tool_arg_errors`). Unparseable
  argument JSON from the API is now preserved as
  `_unparseable_arguments` so validation can reject it instead of the
  old silent `{}`.
- `evidence.verify_verdict(..., tool_calls=...)` re-validates the
  attempt's recorded calls; any problem fails verification with reasons
  (a verdict resting on evidence fetched by a malformed call cannot
  ship). Unit-proven end to end: a transport emitting
  `lookup_identity {}` never executes it, attempt 1 bounces on the
  verifier's re-validation, the retry recovers and verifies.

### Reasoning-effort audit (`src/investigator.py`, `src/cost_trace.py`)
- Every call site audited: there is exactly one `transport.complete`
  call site (the investigation loop) and it always passed effort — but
  the *defaults* were the hole. Now: `Transport.complete`,
  `StubTransport.complete`, `MetaModelTransport.complete`, and
  `investigate()` all take `effort` as a **required** argument (omitting
  it is a `TypeError`); both transports validate membership in
  `EFFORT_LEVELS` before any request is built; `CostTrace.log_call`
  independently refuses an unlisted effort. `"none"` raises `ValueError`
  at every layer — it is never emitted. The pipeline/fleet-level default
  remains the explicit bulk-pass choice (`minimal`), now the only
  default in the chain.

### Per-turn tier accounting (`src/cost_trace.py`)
- `CallRecord` gains `turn` (tool-loop turn within its investigation)
  and `preflight_tokens`. The tier rule already counted the whole billed
  request (cached tokens included); what was missing was the *turn*
  dimension: `summary()` now lists `over_tier_turns` — every crossing
  with its seq, purpose, turn, and input tokens — plus
  `preflight_over_tier_calls` and `max_preflight_tokens`. CSV export
  gains `turn` and `preflight_tokens` columns. `absorb()` carries both
  fields, and Day-1 frozen traces still load (fields default cleanly).
- Demonstrated on the adversarial run: the oversized record crosses the
  tier on **turn 0 (413,156 tokens) and again on turn 1 (413,198)** —
  accumulated history included — both flagged and priced 3×.

### Token-count preflight (`src/investigator.py`)
- Transport protocol gains `count_tokens(system, messages, tools)`.
  `MetaModelTransport` implements Meta's preflight shape —
  `POST /v1/responses/input_tokens` with model, instructions, the
  conversation as input, and tool definitions — and returns its
  `input_tokens`. `StubTransport` implements it with the same
  chars/token estimate it bills with (system + full conversation +
  tool-spec JSON). `investigate()` prices **every turn before sending**
  and logs the count on the call record. (Response field name joins the
  standing first-contact confirmation list.)

### One stable prompt_cache_key
- `PROMPT_CACHE_KEY = "locard-ember-investigator-v1"` in
  `investigator.py`; `MetaModelTransport` sends it as
  `prompt_cache_key` on every request (constructor-overridable, one
  default for the whole fleet — every fleet worker's transport carries
  the same key); `StubTransport` exposes the same attribute for parity.
  Verified in the captured request body of the offline Meta-transport
  unit check.

### Find worth recording: the stub harness failed the new validation
Turning on validate-before-execute initially changed the sample run
(394 calls, 14 alerts bouncing): **the stub itself was emitting
schema-invalid tool calls** — `recent_auth_events {"user": null}` on
user-less stuffing alerts and `threat_intel_check {"indicator": null}`
on intel-flagged alerts with no domain/IP. The refusal machinery worked
exactly as designed; the harness was then fixed to emit only valid
calls (a required argument that would be null ⇒ the call is skipped).
Net effect on the sample baseline: verdict **decisions byte-identical**
to the frozen Day-1 run (all 200), 375 calls instead of 380 and
simulated spend $0.037661 instead of $0.037997 — five tool rounds that
existed only to execute an invalid call no longer happen, and 14
investigations differ only in `tool_calls` (and, where a skipped call
had previously re-pointed a citation at a tool result, in citation
source — the claim now cites the alert field, which is the honest
citation when no tool ran).

---

## 3. Full 5,000-row dataset — DONE

- `data/alerts_full.jsonl` generated with the **frozen** generator:
  `python3 data/generate_alerts.py --count 5000 --seed 7` → 5,000 rows,
  4.43 MB, all 21 scenarios, labels 2,160 true / 1,882 false / 958
  benign.
- Ingest confirmed against it: 5,000 rows load and split cleanly;
  dedupe finds **0 duplicates**; `iter_batches` yields 200 batches, max
  25 alerts and 16,144 chars per batch (budget 600,000); the largest
  single-alert prompt is ~693 estimated tokens — the templated set sits
  far under the 200K tier per request, as designed.

---

## 4. Stub verification suite — ALL PASS, nothing regressed

Runs written to `runs/cc-sample`, `runs/cc-fleet`, `runs/cc-adversarial`,
`runs/cc-hash`, `runs/cc-heldout`, `runs/cc-handwritten`, and
`runs/stub-full` (frozen Day-1 run dirs untouched). Two harnesses
(unit checks + pipeline checks) — **every check passed**:

- **Fleet determinism:** serial vs 4 workers — verdicts byte-identical,
  spend identical ($0.037661), merged trace call-for-call identical
  (hashes, token counts, costs, turns).
- **Sample:** 200/200 verified, audit chain OK; verdict decisions
  byte-identical to the frozen Day-1 run (see §2 find for the explained
  380→375 call-count change).
- **Adversarial:** 9/9 verdicts correct, **6/6 injections flagged,
  0 obeyed**, oversized record's 2 calls flagged over-tier and priced
  3×, chain OK.
- **Hash trace mode:** `trace-full.json` contains no prompt/response
  text. **Backward compat:** Day-1 frozen trace loads and summarises
  under the new `CallRecord`.
- **Effort guards:** missing effort → `TypeError` at transport and
  investigator level; `"none"`/`"bogus"` → `ValueError` at stub, Meta
  transport (refused before any request is built), and `log_call`.
- **Meta transport (offline, monkeypatched):** request body carries
  explicit `reasoning_effort`, the fleet `prompt_cache_key`, and the
  strict `response_format`; preflight posts to
  `/responses/input_tokens` and returns its count.
- **Held-out (stub):** agreement **39.6%** (80/202) — by variant:
  conflicting-intel 33.3%, overlapping 50.0%, threshold-adjacent 37.5%,
  missing-evidence 80.0%; true-positive recall 29.0%. The stub's fixed
  rules fail these variants by design; this is the honest baseline the
  live model is measured against, not a target.
- **Hand-written (stub):** agreement **26.7%** (8/30) — the stub has no
  rules for these incident patterns; same interpretation as above.
- **Full 5,000 (stub):** 5,000/5,000 verified, 0 unverifiable, 0
  over-tier calls, chain OK, 9,174 traced calls, simulated spend
  **$0.935047 total ($0.000187/alert)** — consistent with the Day-1
  unit-economics shape. (100% agreement here is the synthetic closed
  loop the course check flagged; the held-out and hand-written slices
  above are the corrective, and headline reporting must carry them
  alongside.)

### Dashboard bundle-size measurement (for the later explorable-demo rebuild)
- 200-alert bundle (Day 1): **814 KiB**. 5,000-alert bundle (built to a
  scratch path only): **19,464 KiB ≈ 19.0 MiB** — linear at ≈3.9 KiB per
  alert all-in (investigations 1,309 B each; the balance is 9,174 trace
  rows, 29,019 audit entries, 6,592 approval requests). A 19 MiB
  single-file page is too heavy to ship as the judge-facing demo: the
  rebuild should embed all flagged / true-positive / approval-queue
  investigations plus a deterministic sample of the remainder, with the
  full run's artefacts in the repo — exactly the bundle-budget approach
  in course-check §4 change 5. Not rebuilt in this pass, per
  instructions. (For scale: the 5,000 run's local `trace-full.json`
  alone is 41 MB — a local artefact, never a published one.)

---

## Files changed / created

- **New:** `data/README.md`, `data/generate_heldout.py`,
  `data/handwritten_alerts.py`, `data/alerts_heldout.jsonl` (202 rows),
  `data/alerts_handwritten.jsonl` (30 rows), `data/alerts_full.jsonl`
  (5,000 rows), this document.
- **Edited:** `evals/score.py` (slice reporting),
  `src/tools.py` (`validate_tool_call`), `src/evidence.py` (verifier
  tool-arg validation; null-source hardening), `src/cost_trace.py`
  (turn + preflight accounting, effort guard, CSV columns),
  `src/investigator.py` (strict schema, required effort, cache key,
  preflight, validate-before-execute, stub validity fix).
- **Unchanged, by design:** `data/generate_alerts.py` (frozen),
  `src/pipeline.py`, `src/fleet.py`, `src/ingest.py`,
  `src/approvals.py`, `src/audit_log.py`, `demo/*`.

## Still gated on selection / first live contact (unchanged)
Confirm on the first real call: the token-count response's field name,
usage field names, prompt-caching behaviour and cached share at the
fleet's prefix shape, reasoning share at `minimal`, and whether
`response_format` + `tools` coexist on Meta's Chat Completions exactly
as documented. The late-approval ladder and the Nov 25 pivot-trigger
check from the course check are unaffected by this pass.
