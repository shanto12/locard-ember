# Locard Ember — Hosting Status

**Updated Nov 23, 2026. Plan (revised by the user): repo PRIVATE during the build, flipped public only at submission (Dec 1); demo hosted on Cloudflare Pages, not GitHub Pages. Status: both halves are blocked on one short user step each — everything Muse can prepare is prepared.**

## Target end state

- **Repo:** `https://github.com/shanto12/locard-ember` — **private** until Dec 1, then flipped public (the hackathon submission requires a public repo link).
- **Live demo:** Cloudflare Pages project `locard-ember` (direct upload of the dashboard as the index page) → `https://locard-ember.pages.dev` (expected URL once deployed).
- **README** carries the live demo URL near the top, noting the dashboard replays a frozen run (stub-labelled until the live headline run replaces it).

## Blocker 1 — GitHub repo creation (user step)

The GitHub connector (Muse GitHub App) is connected as `shanto12`, and the name `locard-ember` is verified free. But `create_repository` fails for **both** public and private:

> `POST https://api.github.com/user/repos: 403 Resource not accessible by integration`

Repository creation is not a permission this integration holds. The `gh` CLI is installed but unauthenticated, and the connector procedure forbids a separate auth flow (no `gh auth login`, no PATs). No existing repository has been touched.

**Exact step for the user:** create it at [github.com/new](https://github.com/new) — owner **shanto12**, name **`locard-ember`**, **Private**, "Add a README" **off** (empty repo; the prepared snapshot initialises it). Then select `locard-ember` for the Muse GitHub App installation via the connector's repository-selection page so Muse can push.

## Blocker 2 — Cloudflare connection (user step)

The Cloudflare connector at `/opt/hatch/bin/cloudflare` reports **`not_connected`** ("no cloudflare config found") in this environment, and there is no wrangler CLI or stored Cloudflare credential on this machine — so no Pages deployment is possible until the account is connected. The documented flow's connect link:

**Exact step for the user:** open [https://agent.meta.ai/connectors/connect/cloudflare](https://agent.meta.ai/connectors/connect/cloudflare) and complete the consent for the Cloudflare account held under shanto12@gmail.com (the account whose workers.dev subdomain is `shantomathew`).

One caution to verify right after connecting: the connector's authorisation requests `account:read user:read` scopes. If a Pages create/deploy then fails on permissions, the deploy step itself moves to the user (Cloudflare dashboard → Pages → Create → Upload assets, uploading `index.html` — a one-file upload) while everything else stays with Muse.

## What is ready locally (verified Nov 23)

- `index.html` at the project root — a copy of `demo/dashboard.html` ("Locard Ember — Run Replay Dashboard"). It is the single file a Cloudflare Pages direct-upload deployment needs, and it labels its numbers honestly in-page ("STUB TRANSPORT — SIMULATED SPEND").
- The repo publish snapshot is selected and validated against the connector's snapshot limits: **52 files, 8.13 MiB of UTF-8 content** (limits: 2,000 files / 16 MiB): `README.md`, `index.html`, `src/` (10 modules), `data/` (generator + sample + adversarial set), `evals/`, `demo/` (template, builder, built dashboard), `docs/`, and all four stub runs under `runs/` (`stub-sample`, `stub-improved`, `stub-fleet`, `stub-adversarial`).
- **Excluded, verified by the selection script:** every `trace-full.json` (full prompts/responses — never published), all `__pycache__` artefacts.
- **Credential sweep, verified:** grep for key/secret/token/password patterns across the publish set found no credentials — the only hit class is code reading `META_MODEL_API_KEY` from the environment (no value exists yet).
- The README has deliberately **not** been given a "Live demo" line yet — it gets the real, verified URL once the Pages site is live, not before.

## GitHub Pages fallback — why it does not rescue this plan

GitHub Pages was the original route, but it does not fit the revised plan: the repo does not exist yet (Blocker 1), the connector catalogue has no Pages-enable operation, and Pages serving from a **private** repo is a paid-plan feature (GitHub Pro/Team/Enterprise) — the revised plan keeps the repo private until Dec 1, which is exactly when the demo matters least to hide. If Cloudflare stays blocked, the workable variant is: repo created by the user → Muse pushes → user enables Pages in repo Settings (accepting the plan limitation), or the repo flips public early. Cloudflare remains the preferred route.

## Sequence once the two user steps land

1. Muse pushes the 52-file snapshot to the private repo's `main` (one snapshot commit; the selected README.md replaces any generated initial file).
2. Muse creates the Cloudflare Pages project `locard-ember` and deploys `index.html` by direct upload; verifies `https://locard-ember.pages.dev` from the outside (dashboard title/headline visible).
3. Muse adds the "Live demo" line (Pages URL, "replays a frozen run") to the README and pushes that commit; verifies the repo page renders it.
4. This file is updated with the confirmed URLs.

## Dec 1 steps (submission)

1. Rebuild the dashboard from the frozen headline live run (`python3 demo/build_dashboard.py --run runs/<headline> --out demo/dashboard.html`), copy it over `index.html`, redeploy to Cloudflare Pages, and push the updated repo state (README metrics now the measured live numbers).
2. **Flip the repo to public** (repo Settings → General → Danger Zone → Change visibility → Public) — required before submitting, since the submission carries the repo link. If the connector cannot change visibility, this is a user step on the day.
3. Submit on Cerebral Valley with: public repo link, live demo URL, demo video, and the trace export from the headline run.
