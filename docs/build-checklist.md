# Locard Ember — Build Checklist, Nov 23 – Dec 2, 2026

Submission deadline: **Dec 2, 2026, 9:00 PM ET** at the Cerebral Valley event page.
Working rule for the whole window: **aim to be submittable by Dec 1; Dec 2 is buffer, not build time.**
Hard constraints: Muse Ember (`muse-ember-1.0`) only · $10 total Meta Model API spend cap · solo build.

## Prep (done before the window, Nov 19–22)

- [x] Concept locked: Alert triage at scale — Locard's Ember-powered triage engine
- [x] Repo scaffold: pipeline modules, cost/trace logger, hash-chained audit log
- [x] Synthetic dataset generator + 200-row sample, format proven
- [x] Eval harness skeleton (agreement / per-class P-R / severity / cost per alert)
- [x] Demo script outline (docs/demo-script.md)
- [x] Read the Official Rules the moment they publish — published as the waiver page (dated Nov 19, 2026) and reviewed in full Nov 23 (see docs/competitor-and-actions-research.md §2). Acceptance in the portal happens on selection — that part stays on the Mon Nov 23 list below.

## Improvement pass (Nov 23 — from competitor research §3a, all no-key work)

- [x] Reasoning-effort cost control: effort on the Transport interface + both transports, per-effort spend accounting in cost_trace, bulk pass defaults to minimal, retries escalate one level
- [x] Full trace logging: full prompt + response recorded locally (trace-full.json); public export strips content by default; hash mode kept; CSV export added
- [x] Parallel fleet: deterministic coordinator, N Ember workers, alerts/minute in summary.json; fleet verdicts + merged trace proven identical to the serial run
- [x] Tool-calling loop: investigator fetches evidence via lookup_asset / lookup_identity / threat_intel_check / recent_auth_events; verifier checks claims against tool results as well as the raw alert
- [x] Adversarial dataset slice: 6 prompt-injection rows + malformed + oversized records; stub run — 9/9 correct, 6/6 injections flagged in the audit log, none obeyed, oversized calls flagged at 3× tier pricing
- [x] Demo dashboard: single self-contained HTML replaying a run's artefacts; in-page audit-chain re-verification (byte-compatible with audit_log.py, cross-checked in Node) + tamper demo
- [x] README restructured around the four judging criteria + both prize definitions, unit-economics table, prior-work disclosure; offline submission packet drafted (docs/submission-packet.md)

## Mon Nov 23 — Window opens (approvals + credits from 9:00 AM ET)

- [ ] Confirm hackathon approval landed; accept the Official Rules
- [ ] Create the Meta Model API key (dev.meta.ai); store it in the vault, never in the repo
- [ ] Confirm the $10 hackathon credits are on the account
- [ ] Smoke test: one `investigator` call on one alert, end to end through `cost_trace`
- [ ] Verify the trace export shape against what the submission asks for (prompt/token trace)
- [ ] Check cumulative-spend readout works before any bulk run

## Tue Nov 24 — Investigator v1 on the sample set

- [ ] `ingest`: normalisers for SIEM / EDR / identity / threat-intel records; batching under the 200K-token tier (batching done; per-vendor raw-export normalisers remain documented stubs by design — the run uses the normalised schema)
- [x] `investigator`: prompt v1 (glass-box rules: cite every claim, structured verdict out) — done Nov 23, extended with the tool-calling protocol and injection-resistance rule
- [x] Run the 200-row sample; eyeball 20 verdicts against the raw alerts — done in stub mode Nov 23 (runs/stub-improved); the live-API eyeball pass repeats this once credits land
- [x] `evidence`: verifier pass on every verdict — bounce rate and failure reasons logged (stub mode: 0.0% bounce, 487 claims checked; live bounce rate expected non-zero)

## Wed Nov 25 — Approvals, audit, and the human loop

- [x] `approvals`: tier rules wired (Tier 0 auto / Tier 1 analyst / Tier 2 IR lead) — proven in stub runs (265 requests on the sample: 142 Tier 0 executed, 123 held)
- [x] `audit_log`: every investigation, verification, and decision appended; chain verify demoed — including in-page re-verification in the demo dashboard
- [x] Approval queue minimal UI — the demo dashboard's approval section (Tier 1/2 items, replay clicks)
- [ ] Note: applications close 12:00 PM ET today (already applied Nov 19 — no action)

## Thu Nov 26 – Fri Nov 27 — Scale run (US Thanksgiving — solo schedule, keep it async)

- [ ] Generate the full 5,000-row dataset (new seed; keep the 200-row sample for dev)
- [ ] Full investigator run over 5,000 alerts; watch cumulative spend vs the $10 cap live
- [ ] Prompt tuning round: fix the top disagreement classes without breaking citation discipline
- [ ] Second full run if spend allows; freeze the headline run's artefacts (verdicts + trace)

## Sat Nov 28 – Sun Nov 29 — Score it and build the demo surface

- [ ] `evals/score.py` on the headline run: agreement, per-class precision/recall, severity agreement, cost per alert
- [ ] Failure analysis: where Ember disagrees with labels, and whether the labels or the model are wrong
- [x] Dashboard for the demo: alerts triaged, total spend, cost per alert, agreement %, approval queue state, audit-chain status — built early (Nov 23, demo/); rebuilds from the headline run's artefacts in one command
- [ ] Update README headline metrics with MEASURED numbers (replace the targets)

## Mon Nov 30 — Freeze

- [ ] Feature freeze; only bug fixes from here
- [ ] Re-run the full pipeline once from a clean checkout to prove reproducibility
- [ ] Record demo takes against docs/demo-script.md; pick the best

## Tue Dec 1 — Submittable

- [ ] Final 3-minute demo video cut and uploaded
- [ ] Final prompt/token trace exported from `cost_trace` (this is a submission artefact)
- [ ] README final pass: measured metrics, architecture, how to run, rules compliance
- [ ] Dry-run the submission form end to end (repo link, video link, trace file)

## Wed Dec 2 — Submit (deadline 9:00 PM ET)

- [ ] Submit in the morning ET, not the evening — leave the day for surprises
- [ ] Screenshot / save the submission confirmation
- [ ] Log the submission on the goal timeline

## Dec 3–7

- [ ] Judging window — stay reachable for organiser questions
- [ ] Winners announced Dec 7
