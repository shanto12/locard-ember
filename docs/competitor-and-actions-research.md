# Muse Ember Hackathon — Competitor Scan, Organiser Requirements & Improvement Plan

**Researched:** Monday, November 23, 2026 (Day 1 of the build window; window opened today 9:00 AM ET).
**Scope:** Read-only public research. Nothing was posted, joined, submitted, or signed into.
**Method note:** The build window opened ~5 hours before this research and approvals only
started going out today, so **no participant builds for this event are public yet** (verified
below). The strongest available evidence for "what wins here" is the sibling event run by the
same organisers on the same platform three weeks ago — the Meta Global AI Developer Hackathon
(Oct 26 – Nov 4, 2026) — plus Meta's own public statements about Muse Ember usage. Both are
used as proxies and labelled as such.

---

## Headline findings

1. **The Official Rules are already published** — they are the "Waiver" page itself
   (titled *Hackathon Terms & Conditions ("Official Rules") and Event Waiver*, dated
   November 19, 2026). Our checklist item "read the Official Rules the moment they publish"
   can be closed: full text captured and summarised in §2.
2. **No competitor builds are visible yet.** The Cerebral Valley gallery for this event is
   live but contains zero projects; no participant build posts were found on X, LinkedIn,
   Threads, Instagram, Facebook, YouTube, Devpost, Product Hunt, or GitHub as of today.
   A re-scan mid-window (Nov 27–28) is the real competitor scan.
3. **The judging pool just rewarded our exact pattern.** In the sibling Meta Global AI
   Developer Hackathon (5,367 projects, 14 paid winners), the #2 Indie prize ($100K) went to
   **Gatekeeper** — npm malware detection at registry scale that *requires cited evidence*
   for its findings. Other winners: a construction tool producing *verified* punch lists
   ($250K), a clash detector that *proposes and proves* fixes, a superoptimizer *with a
   real-equivalence checker*, a playtest agent that *proves every bug*. Verification/proof
   layers + live working demos + messy real-world domains is the winning formula on this
   platform. Meta also publicly celebrated **AirGuard**, a *safety check* for AI-generated
   code, as best use of the Meta Model API at the AIE Code Summit.
4. **Ties are broken by Technicality.** The rules state ties break on the higher
   Technicality score first. Technicality is therefore the highest-leverage criterion.
5. **Two under-appreciated rule facts:** (a) the $10 cap covers *all* spend — experimentation,
   testing, retries — on a single account, with additional accounts banned; (b) selected
   participants are expected to complete **pre- and post-hackathon surveys**, and a credit
   card may be required for a reimbursed holding charge when credits are issued.
6. **The trace format is unspecified** — the rules demand a "prompt/token trace" but publish
   no format, file type, or template. This is our biggest artefact risk (see §3 risks).
7. **No kickoff, office hours, Discord requirement, or check-ins are published for this
   event** (unlike the Global hackathon, which had all three). The event is explicitly
   "virtual and asynchronous." Any community/session invites, if they exist, will arrive
   with the selection email/portal — an action item, not a current gap.

---

## 1. Competitor scan

### 1a. This event (Muse Ember Hackathon) — as of Nov 23, 2026

| Channel checked | Result |
|---|---|
| Cerebral Valley gallery — https://cerebralvalley.ai/e/muse-ember-hackathon/hackathon/gallery | Page live; **zero projects listed** (checked Nov 23, 20:13 UTC). Submissions become visible here once filed/public. |
| X / Twitter | Direct fetch of x.com is blocked in this environment; Google-indexed X content for "Muse Ember hackathon" returns **only official accounts** (@MetaforDevs, @AIatMeta, @cerebral_valley). No participant build threads found. |
| LinkedIn | Meta for Developers announcement posts only; no participant build posts found. |
| Threads / Instagram / Facebook (social search, Nov 9–23) | Meta's own promo posts (Nov 19) and Ember launch/benchmark commentary only. A recency search for acceptance/building posts returned **zero posts**. |
| YouTube | No participant demo videos. Coverage is Ember launch/benchmark content only (e.g. Denny Digital, Simply AI — model reviews, not hackathon entries). |
| Devpost | Event is **not hosted on Devpost**; no listings found. |
| Product Hunt | Nothing found. |
| GitHub | No Ember-hackathon repos indexed yet. All "Muse hackathon" repos surfaced belong to the Oct–Nov Global event (below). |

**Interpretation:** approvals began today; most of the ≤1,000 selected participants are
silent so far. Expect builds to surface first in the CV gallery (from ~Nov 28 as early
submissions land) and on X in the final 48 hours. **Our Day-1 state — full pipeline proven
end-to-end in stub mode — is ahead of the visible field**, but the sibling event's winners
set the bar at hosted live demos + polished repos, which we do not have yet.

### 1b. The judging pool's revealed preferences — Meta Global AI Developer Hackathon (sibling event)

Same organisers (Meta × Cerebral Valley), same platform, ended Nov 9, 2026; 5,367 projects,
14 paid winners. Sources: winner analysis at blog.arihantdeva.com (Nov 2026, read all 14
winning writeups), DEV recap, Cerebral Valley gallery pages, GitHub repos.

| Prize | Project | What it is | Why it matters to us |
|---|---|---|---|
| Indie 1st — $150,000 | **ControlAnything** (Apolotary) | Quest 3 passthrough: point at a device, a Muse agent writes/tests/deploys its connector live, AR controls appear | Won on a *live, physical, working* demo (2:11 video on real hardware). Demo criterion in action. |
| Indie 2nd — $100,000 | **Gatekeeper** | npm malware detection at registry scale + offline install guard; **"requires cited evidence for its findings"** | **Closest analogue to Locard Ember**: security + scale + cited-evidence discipline. Validates our core pattern with this judging pool. |
| Indie 3rd — $75,000 | **David Barry** | Phone video of a basement → Ontario Building Code answer + draft permit set | Messy real-world domain, document/rule grounding. |
| Indie 4th — $50,000 | **Aurora** | Real-to-sim RL platform that breaks robot policies and retrains them | Technical ambition. |
| Indie 5th — $25,000 | **Video2URDF** | One phone video → measured URDF/MJCF robot model | Single-input → measured, usable artefact. |
| Startup 1st — $250,000 | **Consai / Punchwalk** | Construction punch walks (voice + photos) → **verified**, trade-routed punch lists | Verification layer again, in a field-ops domain. |
| Startup 2nd — $150,000 | **Formwright** | Prompt → schematic, PCB, enclosure, firmware — priced and orderable | End-to-end completeness. |
| Startup 3rd — $75,000 | **ORCA (IssueLab)** | Building-model clash detection that "proposes and **proves** the fix" | Proof, not just detection. |
| Startup 4th — $50,000 | **Voluma Bio** | One micro-CT image → traceable 3D bone measurements | Traceability as the headline. |
| Startup 5th — $25,000 | **Glimmer Scope (Kroonen AI)** | Interpretability atlas of Muse Glimmer 30B (sparse autoencoders on 9 layers) | Deep technical novelty with Meta's own models. |
| Special — Agentic Use-Case | **oqed** | LLM-guided superoptimizer for x86-64 **with a real-equivalence checker** | Agent + independent verifier — our architecture, in compilers. |
| Special — Most Viral | **Playtest Agent (Adrian)** | Plays a game from screenshots, finds bugs, **replays each report and has a judge check it** | Verification loop as the demo hook. |
| Special — Open Weights | **Tessa** | Planet hunter over **76,318** nearby red dwarfs in public TESS data | A big, concrete scale number in the headline. |
| Special — Creative Build | **Team Synthexis** | Webcam gestures as a hands-free controller for music plugins | Novel interaction. |

Also relevant: **Sentinel Ember** (Global event gallery) — wildfire drone swarm with a
**live hosted demo** (sentinel-ember.vercel.app) and a README that explicitly discloses
*"Prior work: the base fire detector model came from an earlier project of ours. Everything
else was built during the hackathon."* That disclosure style is the ecosystem norm (see §3,
risk 4). **EmberScan** (Jude Lee) — phone video → wildfire defensible-space assessment with
a *deterministic rules engine with citations* + agent fix plan, live app — again the
cite-and-verify pattern, rewarded with gallery prominence.

And at the **AIE Code Summit 2026** (Meta × Cerebral Valley, ~200 developers, San Francisco,
mid-November), **Best Use of the Meta Model API went to AirGuard** (Roshni Kobula Raja) —
"a safety check for the AI code that powers robots at airports," publicly congratulated by
@MetaforDevs with demo + code links. Safety/verification is what Meta's judges are
*currently* celebrating.

**Pattern across all of the above:** (1) a verifier/proof layer between the model and the
claim; (2) a live, working demo (hosted app or real hardware), not slides; (3) a messy,
real-world operational domain; (4) one big concrete scale number up front; (5) a repo README
that documents architecture, prior-work disclosure, and how to run it.

### 1c. Judging criteria — the official text (this event)

From the Official Rules (waiver page, §Event Overview):

> **Technicality** — how difficult the Project is to recreate, whether it involves
> technicality beyond the average hackathon project, and how much was built in a short time;
> **Creativity** — how creative the Project is and whether it is something new;
> **Demo** — whether the demo is impressive, well-engineered and working; and
> **Potential** — whether the Project points toward new uses of Muse Ember's coding,
> tool-calling and agentic capabilities.

- **Ties:** broken by the higher **Technicality** score, then by judges' majority vote.
- **Best Frontier Build ($2,500):** "the most impressive, technically ambitious or
  unexpected project built with Muse Ember."
- **Scale the Real World ($2,500):** "solving a real, messy problem at a scale, speed, or
  unit cost that only works because of Ember."
- One submission may compete for — and win — **both** prizes. Judging Dec 3–6; winners
  announced Dec 7, 2026. Judges' decisions are final.

### 1d. What the crowd will build — Ember usage signals (crowding analysis)

Meta's own channels describe what Ember is already being used for, which predicts the
entry mix:

- **Agent Arena production usage** (Meta for Developers, LinkedIn, Nov 2026): "SEO product
  listing copy, pull-request reviews, client tax-law reports, all the way to a malware
  check of a suspicious file. 70% of successful tasks are done in under 2 minutes and cost
  less than 5¢."
- Meta positions Ember's strengths as **tool calls, routing, extraction, and documents** —
  "The gap is widest on document work, where Ember outperforms peers" (LinkedIn). The event
  page itself describes Ember as "built for low-cost coding tasks, tool calls and document
  summarization."
- Independent benchmark coverage (Artificial Analysis via multiple creators, Nov 9–15):
  Ember ≈ Claude Haiku 5.5 on the Intelligence Index (36) at ~⅓ the cost per task
  ($0.14 vs $0.41); Ember leads big on **AutomationBench (37.8 vs 13.9)** and
  **Terminal-Bench (40.9 vs 32.8)**; trails on FrontierCode (27.2 vs 34.9). One-shot demos
  (games, single-file HTML universes) are the most common public Ember content so far.
- **Cost nuance:** Ember's reasoning is mandatory (no off switch) and its default effort is
  **max** (OpenRouter catalog, reported Nov 9) — naive integrations will burn budget on
  reasoning tokens. Deliberate reasoning-effort control is a differentiator (see §3).

**Crowding verdict:** expect a field heavy on document extraction/summarisation, inbox/
content routing, chatbots, and one-shot codegen toys. Security operations is comparatively
open — but "security + cited evidence" specifically is *not* novel to these judges after
Gatekeeper; our differentiation must be the SOC workflow depth (approvals, audit chain,
unit economics at 5,000-alert scale), not citations alone.

---

## 2. Organiser requirements & action items

### 2a. Official Rules — status and where

- **Published.** The Official Rules are the document at
  https://cerebralvalley.ai/e/muse-ember-hackathon/waiver — headed *"Waiver – Muse Ember
  Hackathon"* and titled internally *"Hackathon Terms & Conditions ('Official Rules') and
  Event Waiver"*, executed/dated **November 19, 2026**. Full text fetched and reviewed
  Nov 23, 2026.
- The event page adds: "Official Rules will be published before the hackathon begins on
  November 23, 2026 and **must be accepted by selected participants**," and "Every applicant
  must review and agree to the Event Waiver before applying."
- Event page: https://cerebralvalley.ai/e/muse-ember-hackathon (the
  `~/events/~/e/…` variant renders the same event).

### 2b. Hard requirements from the rules (verified against the primary source)

| Requirement | Rule text (condensed) |
|---|---|
| Model | Project AI functionality must run on **Muse Ember via the Meta Model API only**; "other AI models may not be used." Muse Code use is encouraged, not required. |
| Budget | **$10 hard cap** on *total* Meta Model API spend — "covering all experimentation, testing and the submitted project." No adding funds, no paying for extra usage, **no additional Meta Model API accounts**. Over-cap or other-model submissions are **ineligible for prizes**. |
| Credits | $10 in credits for the 10-day window (Nov 23 9:00 AM ET – Dec 2 9:00 PM ET). "A credit card may be required to apply a holding charge that will be reimbursed." Approvals after Nov 23 → credits within 24 hours of approval. **Build window end is fixed regardless of approval date.** |
| Submission | Via https://cerebralvalley.ai/e/muse-ember-hackathon/hackathon/submit by **Dec 2, 2026, 9:00 PM ET**. Must include: **public GitHub repository link**, **3-minute demo video**, **prompt/token trace** "as proof of Meta Muse Ember usage and amount spent." No format/hosting spec for the video or trace is published anywhere in the rules or event page. |
| Format | Virtual only, **solo only** — one project per participant; team entries not accepted. One submission may win both prizes. |
| Eligibility | Located in the **United States during the Event**, 18+. Excluded: employees/contractors/interns of Meta and Cerebral Valley, government-affiliated individuals, and their immediate family/household members; sanctioned/export-controlled persons. Application fields must be accurate and truthful — false information may result in disqualification. |
| Selection | ≤1,000 applicants, rolling review. Applications close **Nov 25, 2026, 12:00 PM ET** (or earlier if the cap fills). Review criteria (event page): (1) technical skill shown in the described AI project; (2) project idea clarity, feasibility, and fit for "building with Muse Ember for under $10." |
| Surveys | Event page: "Selected participants will be asked to complete a **short survey before and after the hackathon** to share feedback. Answers are not used in participant selection." |
| Sessions / community | **None published for this event** — no kickoff livestream, workshops, office hours, Discord join, or check-ins appear on the event page or in the rules; the event is described as "virtual and asynchronous." (Contrast: the Global hackathon had a kickoff livestream and Discord office hours.) The rules' Code of Conduct references "chat platforms, video calls, forums" generically. Cerebral Valley's fastest contact is the message button on https://cerebralvalley.ai/u/cv. **Any Discord/session invites, if they exist, will come with the selection email or portal — must be checked on selection.** |
| Winner verification | Before awarding a prize, organisers may request **government-issued ID, source code, or a signed declaration of eligibility and originality**; failure/declining forfeits the prize. Winners provide tax forms (**W-9** for US persons) and bear taxes/fees. |
| IP / licence | Entrant **retains ownership** of the submission, but grants organisers a **perpetual, irrevocable, worldwide, royalty-free, non-exclusive licence** to use/exploit it for any purpose including marketing. Separately, anything shared during the Event ("Materials") is deemed **non-confidential** under a broad licence — do not share production Locard internals beyond the hackathon build in event channels. Submission must be the participant's original work; open-source components allowed if licences are followed. |
| Conduct | Professional conduct required in all virtual spaces; organisers may disqualify for disruptive behaviour. |

### 2c. Action items

**DONE**
- [x] Application submitted (Nov 19) — status Pending as of Nov 23.
- [x] Event Waiver reviewed/agreed as part of applying (required pre-application per event page).
- [x] Official Rules located, fetched in full, and reviewed (this document, Nov 23) — closes the checklist's "read the Official Rules" item; the rules were published as the waiver page, dated Nov 19.
- [x] Offline build complete and proven in stub mode (see `docs/day1-status.md`): pipeline, verifier, approvals, audit chain, cost/trace logger with $10-cap enforcement.
- [x] Demo script outline exists (`docs/demo-script.md`); day-by-day checklist in place.

**PENDING-SELECTION** (triggered by the approval email/portal)
- [ ] **Accept the Official Rules** in the portal on selection.
- [ ] **Complete the pre-hackathon survey** when it arrives.
- [ ] **Create the Meta Model API key** (dev.meta.ai); store in the vault, never in the repo; confirm the **$10 credits** are on the account; be ready for a **credit-card holding charge** (reimbursed).
- [ ] **Inspect the real submission form** at the submit URL after sign-in (public fetch renders only the event page): capture the exact fields — video hosting/format accepted, trace upload format, project-description fields, whether a track must be chosen. This resolves the trace-format risk (§3).
- [ ] **Check the approval email + portal for anything not on the public page**: Discord/community invite, office hours, kickoff or Q&A sessions, organiser contact channel.
- [ ] First-contact API calibration (already on the build checklist): real usage-field names, prompt-caching behaviour, reasoning-token share; verify `cost_trace` against the API's own numbers before any bulk run.
- [ ] **Post-hackathon survey** after Dec 2.
- [ ] If winning: ID + source code + signed originality/eligibility declaration + W-9 readiness (Dec 3–7 window; stay reachable per checklist).

**ACTIONABLE NOW** (no key needed)
- [ ] Execute the §3(a) improvement list — reasoning-effort control, parallel Ember fleet, real tool-calling, live demo dashboard, adversarial dataset slice, README restructure, offline submission packet.
- [ ] Draft every submission-form text offline (project name, one-liner, long description, both-prize framing) so Dec 1 is paste-and-submit.
- [ ] **Re-scan competitors on Nov 27–28 and Dec 1**: CV gallery + X/Threads — submissions and build posts will appear then; adjust demo emphasis if a near-identical SOC project surfaces.
- [ ] Keep full prompt/response logs locally from the first real call (not only prompt hashes) so the trace can be exported in *any* format the submit form turns out to want.

---

## 3. Improvement plan for Locard Ember

Ranked within each band by expected score impact. Criterion tags: **T**echnicality,
**C**reativity, **D**emo, **P**otential, **S**cale-the-Real-World fit.

### (a) Doable now, without the API key

1. **Reasoning-effort cost engineering, built into the transport now. [T, S]**
   Ember's reasoning is mandatory and defaults to *max* effort; that is the largest hidden
   cost in any naive build. Add per-call reasoning-effort control to `MetaModelTransport`
   (minimal/low for first-pass triage; higher only for escalations) and per-effort spend
   accounting in `cost_trace`. This is a concrete, checkable engineering claim —
   "we cut cost per alert by deliberately throttling reasoning" — that most entrants will
   not have, and it directly feeds the Scale prize's "unit cost that only works because of
   Ember" test.
2. **Parallel Ember fleet under a deterministic coordinator. [P, T, S]**
   Restructure the runner so N Ember investigator workers process the queue concurrently,
   coordinated by deterministic code (no other model — pairing with a larger planner model,
   as in Meta's cookbook recipes, is **banned** for the submitted project's AI
   functionality). Meta's own cookbook popularises "Ember subagents run the repeated,
   high-volume work in parallel"; an Ember-only fleet is the legal, on-brief version.
   Headline metric becomes alerts/minute alongside cost/alert.
3. **Real tool-calling in the investigation loop. [P, T]**
   The Potential criterion literally names "tool-calling." Give the investigator API
   function-calling tools (`lookup_asset`, `lookup_threat_intel`, `check_authorisation`,
   `recent_auth_events`) served by deterministic local services, so verdicts rest on
   evidence the model *fetched*, not only on the prompt payload. The cookbook's
   tool-calling and interleaved-reasoning recipes are the reference implementations.
4. **A live, judge-facing demo surface fed by run artefacts. [D]**
   Build the dashboard now (offline-capable, driven by stub runs; real runs drop in later):
   queue draining in real time, spend ticker vs the $10 cap, per-effort cost split,
   approval queue with the human click moment, audit-chain re-verify button, and a
   one-click tamper demonstration. Host it (read-only replay of the frozen headline run)
   so the submission can carry a **live demo link** — the sibling event's winners
   consistently shipped one (e.g. sentinel-ember.vercel.app).
5. **Adversarial "hard queue" dataset slice. [C, T, D]**
   Extend `generate_alerts.py` with ambiguous cases, conflicting intel, and
   **prompt-injection attempts embedded in alert fields** (a log line instructing the
   investigator to auto-close everything). The glass box catching an injection on camera
   is the single most memorable demo beat available to us, and it is a genuinely novel
   SOC-specific angle (Creativity) that document-processing entries cannot copy.
6. **README restructure around the four criteria + both prize definitions. [all]**
   Sections mapped to Technicality / Creativity / Demo / Potential; a unit-economics table
   that answers the Scale prize in its own words ("a scale, speed, or unit cost that only
   works because of Ember": 5,000 alerts, $X total, $0.000Y/alert, vs the same workload on
   a frontier model); a **"Prior work vs built in-window"** disclosure (Locard design
   pre-exists; the Ember re-implementation is the hackathon build) following the
   Sentinel Ember precedent; and the trace file explained as a first-class artefact.
7. **Offline submission packet. [D]**
   Final project description (short + long), both-prize framing paragraph, timed video
   script (see (c)), trace README. The submit form cannot be inspected until sign-in;
   having every field's text ready makes Dec 1 a paste operation.

### (b) Doable once credits land

1. **Spend governance with hard partitions. [risk control]**
   The cap covers experimentation too. Partition the $10 in `cost_trace` (suggested:
   ≤$1.50 dev/tuning, ≥$6.00 reserved for headline runs, ~$0.50 contingency, remainder
   buffer) with a kill switch per partition. Log every smoke test against the same ledger
   that becomes the submission trace.
2. **Two-tier investigation for the headline run. [S, T]**
   Tier 1: all 5,000 alerts at minimal reasoning effort with the cached system prefix
   (cached input is $0.004/1M vs $0.10/1M fresh — a 25× lever; our stub already models the
   system prompt as cached input: 60,800 of 99,333 input tokens). Tier 2: Ember
   re-investigation at higher effort only for bounced, uncertain, or high-severity cases.
   Measure and headline both effects: cost/alert down, true-positive agreement up.
3. **Verify prompt caching on first contact and publish the measured cached-token share.**
   The cookbook has a dedicated prompt-caching recipe ("reuse a stable prompt prefix and
   measure cached tokens") — matching Meta's own taught pattern, with receipts, is exactly
   the kind of detail Technicality rewards.
4. **Tuning rounds with a spend ceiling per round**, aimed only at the top disagreement
   classes from the 200-row live run (per checklist), never open-ended iteration — every
   tuning call spends submission money.
5. **Freeze the headline run's artefacts as the demo's data** — the video shows the *real*
   trace, real spend ticker, real eval scores; the stub numbers never appear in the
   submission.

### (c) Demo / video specific (3 minutes, hard limit per the rules)

Timed beats against `docs/demo-script.md`:
- **0:00–0:20 — the messy problem.** SOC alert flood; analyst-hours cost; "every vendor
  demo uses a frontier model at frontier prices."
- **0:20–1:20 — the live run.** Queue draining at fleet speed; spend ticker crawling to a
  few dollars; verdicts appearing *with their citations*; counters: alerts, $ spent,
  cost/alert, cached-token share.
- **1:20–1:50 — the glass-box moment.** A verdict is bounced for a bad citation and
  retried live; then the injected malicious alert is caught and escalated, not obeyed.
- **1:50–2:20 — the human moment.** A Tier 2 destructive action waits; the analyst clicks
  approve; the audit chain re-verifies end-to-end on camera; a tampered copy fails
  verification at the flipped entry.
- **2:20–3:00 — the numbers and the future.** 5,000 alerts, total spend, cost/alert,
  agreement %; the trace file shown as the submission's proof ("every prompt, every
  token, every cent"); one line of Potential: the same fleet pattern applied to any
  high-volume ops queue.
- Production rules: front-load the scale number in the first 10 seconds; captions on;
  **never depend on a live API call succeeding on camera** — replay the frozen real run
  (labelled with its date) if recording hits API trouble; prepare both a video *link*
  (unlisted YouTube/Loom) and a *file*, since the rules publish no hosting spec.

### Risks the research exposes in our current plan

1. **Trace-format mismatch (highest artefact risk).** Rules require a "prompt/token
   trace" with no published format. Our export stores prompt *hashes* + token counts; if
   the form expects full prompts, a specific JSON/CSV shape, or an upload vs a link, we
   must be able to regenerate instantly. *Mitigation:* log full prompts/responses locally
   from the first real call; inspect the submit form the day selection lands.
2. **Cap accounting.** All experimentation counts against the same $10, on one account,
   with retries (our bounce-retry doubles some calls by design) and mandatory reasoning
   tokens both spending silently. *Mitigation:* §3(b)1 partitions + per-effort accounting
   from §3(a)1; treat the stub-mode $0.0239/200-alerts figure as a floor, not a forecast —
   real reasoning tokens will raise it.
3. **"Security + citations" is a known quantity to these judges** after Gatekeeper's
   $100K win. Our edge must be workflow depth and unit economics, and the README/demo
   should say so explicitly rather than leading with citations alone.
4. **Pre-existing product (Locard) originality surface.** The Ember rules contain **no**
   "must be built during the window" clause, and the submission warranty is originality +
   ownership (winners may be asked for source code and a signed originality declaration).
   The Ember re-implementation is new work; the underlying Locard design pre-dates the
   event. *Mitigation:* the prior-work disclosure in §3(a)6 — the ecosystem norm, used by
   Global-event entrants — plus keeping the repo scoped to the hackathon build.
5. **Selection timing.** Application still Pending; approvals roll, credits arrive within
   24h of approval, and the Dec 2 deadline does not move. Every no-key item is done or
   listed in §3(a) — the plan is correctly front-loaded; the residual risk is a very late
   approval compressing (b) and (c). *Mitigation:* the Dec 1 "submittable" target already
   in the checklist; keep it.
6. **Video spec unknowns.** "3 minute demo video" — no hosting, format, or size spec
   published. Prepare link + file; keep runtime ≤3:00.
7. **Licence awareness.** Submitting grants organisers a perpetual royalty-free licence
   over the submission, and event-channel "Materials" are non-confidential. Keep
   production Locard internals out of the repo and channels; the hackathon build only.

---

## Sources (all accessed November 23, 2026)

**Primary (organiser) sources**
- Official Rules / Event Waiver — https://cerebralvalley.ai/e/muse-ember-hackathon/waiver
  (full text fetched Nov 23, 2026; document dated November 19, 2026)
- Event page — https://cerebralvalley.ai/e/muse-ember-hackathon (also via
  https://cerebralvalley.ai/events/~/e/muse-ember-hackathon)
- Submission portal (renders event page publicly; form requires sign-in) —
  https://cerebralvalley.ai/e/muse-ember-hackathon/hackathon/submit
- Event gallery (empty as of Nov 23, 20:13 UTC) —
  https://cerebralvalley.ai/e/muse-ember-hackathon/hackathon/gallery
- Meta for Developers, LinkedIn — Muse Ember hackathon announcement + Agent Arena usage
  data + Ember benchmark positioning — https://www.linkedin.com/showcase/meta-for-developers/
- Meta for Developers announcement posts, Nov 19, 2026 — Threads
  https://www.threads.com/@metafordevelopers/post/Df8GyHGj0xd · Instagram
  https://www.instagram.com/p/Df8GuWmDxf7/ · Facebook (MetaforDevelopers post, Nov 19, 2026)
- @MetaforDevs on X (via indexed profile mirror, crawled Nov 22–23, 2026) — hackathon
  announcement; AirGuard "best use of the Meta Model API," AIE Code Summit —
  https://www.instalker.org/MetaforDevs
- Meta Model API Cookbook (prompt caching, tool calling, reasoning, Ember subagent
  recipes) — https://dev.meta.ai/docs/cookbook
- Developer News, Meta for Developers ("Start building with Muse Ember…") —
  https://developers.meta.com/resources/blog/

**Sibling event (Meta Global AI Developer Hackathon, Oct 26 – Nov 4, 2026)**
- Winner pattern analysis (all 14 winning writeups) —
  https://blog.arihantdeva.com/blog/meta-ai-hackathon-winners-2026
- Results recap — https://practicaldev-herokuapp-com.global.ssl.fastly.net/moruku36/the-meta-ai-hackathon-is-over-what-the-winners-of-5367-projects-built-and-what-i-learned-by-glc
- Results/coverage — https://reconscribe.com/meta-global-ai-developer-hackathon-2026/
- Gallery projects — Sentinel Ember
  https://cerebralvalley.ai/e/meta-ai-developer-hackathon/hackathon/gallery/1346 ·
  MUSE (verification layer) …/gallery/1732 · MusePort …/gallery/3103
- Repos — Gatekeeper pattern via gallery summaries above; EmberScan
  https://github.com/judescripts/emberscan · ControlAnything
  https://github.com/Apolotary/controlanything · Ode https://github.com/hubeiqiao/ode-muse-body
- Event structure comparison (kickoff livestream, Discord office hours) —
  https://dev.meta.ai/events/global-hackathon and the Global event waiver,
  https://cerebralvalley.ai/e/meta-ai-developer-hackathon/waiver

**Model facts / third-party**
- SMF Clearinghouse, "One-Shot: Muse Ember Builds a Living Universe for a Penny"
  (reasoning mandatory, default effort max, per-call receipt) — Nov 9, 2026 —
  https://www.smfclearinghouse.com/blog/2026-11-09-muse-ember-aether-one-shot/
- OpenRouter × Meta Build Day "$1 Challenge" brief ("creative, unexpected applications…
  push the boundaries") — https://app.notion.com/p/Build-Day-OpenRouter-x-Meta-4102fd57c4dc808da9c8eaa351d460ad
- Ember launch/benchmark explainers, Nov 9–15, 2026 — Instagram: @dennydigital_
  https://www.instagram.com/reel/DfuDQqbEaze/ · @simplyaishow
  https://www.instagram.com/reel/Dfp4fHvDjnS/ · @i_m_joshwilson
  https://www.instagram.com/p/DfjwNpLD6FI/ · @emizentech.ai
  https://www.instagram.com/p/DfjVzaeknM1/
- HackList listing (secondary; dates/prizes corroborate the primary sources) —
  https://hacklist-omega.vercel.app/
- Cerebral Valley platform notes (gallery mechanics; contact via /u/cv) —
  https://cerebralvalley.ai/llms-full.txt

**Our own artefacts**
- `README.md`, `docs/build-checklist.md`, `docs/day1-status.md` in this repo (read Nov 23, 2026).
