# Locard Ember — Submission Packet (offline, ready for Dec 1)

Everything the submission needs, drafted **before** the form is visible, so
Dec 1 is paste-and-submit. The form itself can only be inspected after
sign-in/selection — the first task when selection lands is to open
https://cerebralvalley.ai/e/muse-ember-hackathon/hackathon/submit, capture
its exact fields, and map this packet onto them (video hosting/format and
trace upload shape are unpublished until then).

Deadline: **Dec 2, 2026, 9:00 PM ET**. Target: submit **Dec 1**.

---

## 1. Submission checklist

**Repository (public GitHub)**
- [ ] Repo created public, containing: `src/`, `data/` (generator + sample + adversarial set), `evals/`, `demo/`, `docs/`, `README.md`, the frozen headline run under `runs/`
- [ ] README headline metrics updated with **measured live numbers** (stub/simulated labels removed or kept only where a number is genuinely a projection)
- [ ] No API key, no credentials, no production Locard material anywhere in the repo (check `trace-full.json` before publishing — it contains full prompts/responses; publish the public `trace.json` shape in the repo, keep the full log as the upload artefact if the form wants content)
- [ ] Prior-work disclosure section present in README (already drafted)

**Demo video (≤ 3:00, hard limit)**
- [ ] Recorded against `docs/demo-script.md` beats, showing the **real** headline run's artefacts (dashboard replay of the frozen live run is acceptable and labelled; never a live API call on camera)
- [ ] Both a **link** (unlisted YouTube or Loom) and a **file** prepared — the rules publish no hosting spec
- [ ] Captions on; the scale number lands in the first 10 seconds

**Prompt/token trace**
- [ ] `runs/<headline>/trace.json` — public shape (hashes + counts + costs), the default upload
- [ ] `runs/<headline>/trace-full.json` — full prompts + responses, ready if the form wants content
- [ ] `runs/<headline>/trace.csv` — spreadsheet shape, ready if the form wants CSV
- [ ] Trace totals reconcile with the dashboard and README (same artefact, three views)

**Form answers** — drafted in §2 below; paste, don't compose, on the day.

**Rules/eligibility**
- [ ] Official Rules accepted in the portal (on selection)
- [ ] Pre-hackathon survey completed; post-hackathon survey diarised for after Dec 2
- [ ] One account only; total spend ≤ $10 across everything (the trace *is* the proof)
- [ ] If selected as a winner (Dec 3–7): government ID, source code, signed originality/eligibility declaration, W-9 — be reachable

## 2. Drafted form answers

**Project name**
> Locard Ember

**One-liner**
> Locard's glass-box security investigator, rebuilt on Muse Ember: a fleet of Ember investigators triages 5,000 security alerts end to end — every verdict cited, every destructive action human-approved, every cent traced — inside a $10 total API budget.

**Short description**
> Security teams drown in alerts, and triage is the expensive part: a human analyst costs dollars per alert, and a frontier model costs more than the queue can bear. Locard Ember investigates every alert end to end with Muse Ember as the only model. A parallel fleet of Ember investigators fetches evidence with tool calls (asset inventory, identity store, threat intel, auth history), and every claim in every verdict cites the evidence it rests on. A deterministic verifier — no model — re-checks every citation against the raw alert and the recorded tool results; anything uncited is bounced, retried one reasoning-effort level up, or escalated to a human as unverifiable. Destructive actions sit in a tiered approval queue (analyst for reversible containment, IR lead for destructive actions). Every step lands in a SHA-256 hash-chained audit log, and every call in a full prompt/token trace with per-effort spend accounting against the $10 cap. It even catches the queue fighting back: alerts with prompt-injection attempts embedded in their fields are flagged in the audit log and investigated on their signals, never obeyed.

**Long description / technical notes** *(extend the short description with:)*
> Architecture: ingest (normalise, dedupe, injection scan, sub-200K batching) → fleet (N Ember investigators, deterministic coordinator, per-worker traces merged in alert order — byte-identical bookkeeping to a serial run) → evidence verifier → tiered approvals → hash-chained audit. Cost engineering: cached system prefix (68% of input tokens at the cached rate in the stub-measured token shape), minimal reasoning effort for the bulk pass with escalation only on bounced verdicts, and the 200K long-context tier treated as a bug the trace flags. Evaluation: labelled synthetic SOC set (21 scenarios plus an adversarial slice of injections, malformed, and oversized records), scored for label agreement, per-class precision/recall, severity agreement, verification pass rate, and cost per alert. The demo dashboard is a single self-contained HTML file that replays the frozen headline run — including re-verifying the audit chain in the page and a tamper demo that breaks it at the flipped entry.

**Best Frontier Build framing**
> A fleet of small-model investigators with proof obligations: tool-calling agents whose every claim is machine-checked against fetched evidence, that refuse instructions smuggled inside the data they investigate, and that leave a hash-chained, re-verifiable record of the whole run — an agentic system engineered like infrastructure, not a wrapper around a completion call.

**Scale the Real World framing**
> SOC triage only works at a unit cost of effectively zero per alert. Locard Ember's measured cost shape — [LIVE: $X total for 5,000 alerts, $0.000Y per alert] — is roughly 40× cheaper than the same workload at frontier rate-card prices, and it comes from engineering Ember's specific economics: cached prefixes, throttled reasoning effort, sub-tier batching, and retries spent only where a verifier demands them. That is a scale and unit cost that only works because of Ember.

**What was built during the hackathon** *(disclosure, mirrors the README)*
> Locard's glass-box design (cited verdicts, tiered approvals, hash-chained audit) pre-dates the hackathon. Everything in the submitted repo — the Ember transport and tool-calling investigator, the parallel fleet, the reasoning-effort cost engineering, the adversarial dataset slice, the replay dashboard — was built during the event window, re-implementing that design on Muse Ember as the sole model under the $10 budget.

## 3. Day-of (Dec 1) sequence

1. Re-run the full pipeline once from a clean checkout; freeze the headline run's artefacts.
2. Rebuild the dashboard from the headline run; confirm the totals card, README, and trace agree to the cent.
3. Open the submit form (signed in); map §2 onto its fields; note the video/trace shapes it wants and pick the prepared artefacts to match.
4. Upload: repo link, video link (+ file if asked), trace (shape per form), descriptions.
5. Screenshot/save the submission confirmation; log it on the goal timeline.
6. Dec 2 stays buffer. Dec 3–7: stay reachable for organiser questions.
