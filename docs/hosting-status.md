# Locard Ember — Hosting Status

**Updated Nov 23, 2026. Plan (revised by the user): repo PRIVATE during the build, flipped public only at submission (Dec 1); demo hosted on Cloudflare Pages, not GitHub Pages. Status: the repo is created and the publish snapshot is pushed and verified, and a second commit carrying the course-check implementation has been pushed on top (Repo section below). The Cloudflare Pages half still waits on one short user step (connector consent).**

## Target end state

- **Repo:** `https://github.com/shanto12/locard-ember` — **private** until Dec 1, then flipped public (the hackathon submission requires a public repo link).
- **Live demo:** Cloudflare Pages project `locard-ember` (direct upload of the dashboard as the index page) → `https://locard-ember.pages.dev` (expected URL once deployed).
- **README** carries the live demo URL near the top, noting the dashboard replays a frozen run (stub-labelled until the live headline run replaces it).

## Repo — DONE (Nov 23)

The repo exists and the snapshot is pushed and verified:

- **Repo:** [https://github.com/shanto12/locard-ember](https://github.com/shanto12/locard-ember) — **private** (re-verified via API after the push), default branch `main`.
- **Creation route:** the Muse GitHub App integration cannot create repos (`POST https://api.github.com/user/repos: 403 Resource not accessible by integration`, for public and private alike), so the repo was created with the user's full-access classic PAT through the legacy GitHub connector CLI (`~/workspace/custom-connectors/custom.legacy-github/bin/gh.py`), on the user's instruction. All GitHub calls for the push used that CLI.
- **Snapshot commit:** `c89f7dfb98075b93a27629a1149cb41ebb6adf40` — "Initial commit: Locard Ember — Ember hackathon build (stub-run preview)"; tree `59ca14d1284139452b6875f7f389d1afafcce8b3`.
- **Course-check commit (Nov 23, second push):** "Course-check implementation: hardened eval slices, strict output, tier accounting, 5,000-row dataset" — the full current publish set (110 files, ~46 MB: the course-check changes across `src/`, `data/`, `evals/`, `docs/`, plus the new `runs/cc-*` and `runs/stub-full` run artefacts) as one commit on top of the previous head `a130fabe4ed47b9fc24d73f421e5f4719d45695e`, pushed via the same legacy-PAT Git Data API route with the same exclusions (every `trace-full.json`, all `__pycache__`) and a clean credential sweep. This commit's own SHA is recorded in the local copy of this file only — a pushed file cannot contain the SHA of the commit that carries it.
- **Push method:** Git Data API via `gh.py` (blobs → tree → commit → ref update). Two mechanics worth remembering: (1) the Git Data API returns `409 Git Repository is empty` until a first commit exists, so a bootstrap commit (`21c7634a2f450a895caf16388da1d86ccd77af2c`, Contents API, README only) initialised the repo and the snapshot commit sits on top of it; (2) `gh.py` takes its JSON body as a command-line argument and the kernel caps a single argument at 128 KiB, so the 15 oversized blobs (up to 1.66 MB) were sent through gh.py's own code in-process — same module, same surrogate auth.
- **Verified from the API:** the recursive tree of the snapshot commit lists **53 blobs**; the local publish set is also 53 files (the earlier "52" count predates this status file itself). Every remote path matches the local set, every blob size matches the local file size, and the README fetched back from the repo renders the project title ("# Locard Ember").
- **Exclusions re-verified on this pass, before pushing:** every `trace-full.json` and all `__pycache__` excluded; credential grep over the publish set clean — the only hits are code reading `META_MODEL_API_KEY` from the environment (no value exists yet).

## Blocker 2 — Cloudflare connection (user step)

The Cloudflare connector at `/opt/hatch/bin/cloudflare` reports **`not_connected`** ("no cloudflare config found") in this environment, and there is no wrangler CLI or stored Cloudflare credential on this machine — so no Pages deployment is possible until the account is connected. The documented flow's connect link:

**Exact step for the user:** open [https://agent.meta.ai/connectors/connect/cloudflare](https://agent.meta.ai/connectors/connect/cloudflare) and complete the consent for the Cloudflare account held under shanto12@gmail.com (the account whose workers.dev subdomain is `shantomathew`).

One caution to verify right after connecting: the connector's authorisation requests `account:read user:read` scopes. If a Pages create/deploy then fails on permissions, the deploy step itself moves to the user (Cloudflare dashboard → Pages → Create → Upload assets, uploading `index.html` — a one-file upload) while everything else stays with Muse.

## What is ready locally (verified Nov 23)

- `index.html` at the project root — a copy of `demo/dashboard.html` ("Locard Ember — Run Replay Dashboard"). It is the single file a Cloudflare Pages direct-upload deployment needs, and it labels its numbers honestly in-page ("STUB TRANSPORT — SIMULATED SPEND").
- The repo publish snapshot is selected and validated against the connector's snapshot limits: **53 files, 8.14 MiB of UTF-8 content** (limits: 2,000 files / 16 MiB; the count was 52 before this status file itself was added): `README.md`, `index.html`, `src/` (10 modules), `data/` (generator + sample + adversarial set), `evals/`, `demo/` (template, builder, built dashboard), `docs/`, and all four stub runs under `runs/` (`stub-sample`, `stub-improved`, `stub-fleet`, `stub-adversarial`). **Pushed Nov 23 — see the Repo section above.**
- **Excluded, verified by the selection script:** every `trace-full.json` (full prompts/responses — never published), all `__pycache__` artefacts.
- **Credential sweep, verified:** grep for key/secret/token/password patterns across the publish set found no credentials — the only hit class is code reading `META_MODEL_API_KEY` from the environment (no value exists yet).
- The README has deliberately **not** been given a "Live demo" line yet — it gets the real, verified URL once the Pages site is live, not before.

## GitHub Pages fallback — why it does not rescue this plan

GitHub Pages was the original route, but it does not fit the revised plan: the connector catalogue has no Pages-enable operation, and Pages serving from a **private** repo is a paid-plan feature (GitHub Pro/Team/Enterprise) — the revised plan keeps the repo private until Dec 1, which is exactly when the demo matters least to hide. If Cloudflare stays blocked, the workable variant is: user enables Pages in repo Settings (accepting the plan limitation), or the repo flips public early. Cloudflare remains the preferred route.

## Sequence once the Cloudflare step lands

1. ~~Muse pushes the snapshot to the private repo's `main`~~ — **DONE Nov 23** (commit `c89f7dfb98075b93a27629a1149cb41ebb6adf40`; see the Repo section above).
2. Muse creates the Cloudflare Pages project `locard-ember` and deploys `index.html` by direct upload; verifies `https://locard-ember.pages.dev` from the outside (dashboard title/headline visible).
3. Muse adds the "Live demo" line (Pages URL, "replays a frozen run") to the README and pushes that commit; verifies the repo page renders it.
4. This file is updated with the confirmed URLs.

## Dec 1 steps (submission)

1. Rebuild the dashboard from the frozen headline live run (`python3 demo/build_dashboard.py --run runs/<headline> --out demo/dashboard.html`), copy it over `index.html`, redeploy to Cloudflare Pages, and push the updated repo state (README metrics now the measured live numbers).
2. **Flip the repo to public** (repo Settings → General → Danger Zone → Change visibility → Public) — required before submitting, since the submission carries the repo link. If the connector cannot change visibility, this is a user step on the day.
3. Submit on Cerebral Valley with: public repo link, live demo URL, demo video, and the trace export from the headline run.
