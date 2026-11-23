# Locard Ember — 3-Minute Demo Video Outline

Format: screen recording with voiceover. Every number shown on screen comes from the
headline run's real artefacts (verdicts file, trace export, eval report) — no staged figures.
Timings are targets; the video must land at or under 3:00.

## Beat sheet

**0:00–0:20 — The hook**
- Screen: a SOC queue counter climbing — thousands of alerts, a small team.
- Line: "A security team drowns in alerts. Most are noise, some are the start of a breach, and telling them apart is the expensive part. This is Locard Ember — Locard's glass-box investigator, rebuilt on Meta's Muse Ember."

**0:20–0:45 — The design in one breath**
- Screen: the architecture diagram from the README, highlighting the four Locard rules.
- Line: "Four rules. Investigate every alert end to end across SIEM, EDR, identity and threat intel. Cite evidence for every claim. No destructive action without a human. And log everything in a hash chain anyone can re-verify."

**0:45–1:25 — The scale run (the headline)**
- Screen: the live dashboard during the 5,000-alert run — counters for alerts triaged, cumulative spend, cost per alert, all moving in real time.
- Line: "Five thousand alerts. One model — Muse Ember, nothing else. Watch the spend: the whole run costs less than a cup of coffee, because the pipeline batches under Ember's 200K-token pricing tier and caches what it reuses."
- Show the final totals card: alerts triaged · total spend · cost per alert (measured figures).

**1:25–1:55 — Open one investigation (the glass box)**
- Screen: one true-positive investigation, verdict beside the raw alert; each claim highlights its cited evidence field as the cursor passes.
- Line: "Every claim cites its evidence. And this is not decoration — a deterministic verifier re-checks every citation against the raw alert. If a claim is not supported, the verdict is rejected, not shipped."

**1:55–2:20 — The tiered approval moment**
- Screen: the investigator recommends isolating a host / disabling a user; the action lands in the Tier 1 queue; a Tier 2 action (egress block) shows as held for an IR lead. Approve one with a click.
- Line: "Locard never lets a model pull a destructive lever alone. Reversible actions need one analyst. Destructive ones need an IR lead. Zero destructive actions ran without a human in this run."

**2:20–2:40 — The audit chain, verified live**
- Screen: terminal — run the chain verification over the run's audit log; green result. Then the eval report: agreement with human labels, per-class precision/recall.
- Line: "Every investigation, verdict and approval is in a hash-chained log. Verify it live — unbroken. Against human labels, the investigator agreed [X]% of the time, and [Y]% on true positives."

**2:40–3:00 — The close**
- Screen: totals card again + repo URL.
- Line: "Locard Ember: five thousand alerts investigated, every verdict cited, every cent traced — for [total spend] of a ten-dollar budget. Glass-box security operations, at Ember prices. The code, the data generator and the full prompt and token trace are in the repo."

## Shot list / assets needed

- [ ] Dashboard view with live counters (build window, Nov 28–29)
- [ ] One clean true-positive investigation walkthrough (pick from headline run)
- [ ] Approval queue approve/deny interaction
- [ ] Terminal chain-verification run
- [ ] Eval report screen
- [ ] Totals card (measured metrics) — generate from the trace export, do not hand-type

## Fallbacks

- If a live run is too slow to film, film the real dashboard replaying the headline run's
  recorded verdicts/trace — the artefacts are real either way; say "recorded run" on screen.
- Keep a pre-recorded full take as insurance; re-record only the metrics card if numbers change.
