# CI

Everything that runs in GitHub Actions, grouped by when it runs. Every
workflow lives in `.github/workflows/` and follows the same
conventions:

- **Pinned actions** — third-party actions are pinned to full-length
  commit SHAs (tag in a trailing comment); Dependabot proposes bumps.
- **Rust toolchains** — install through the runner image's preinstalled
  `rustup`, not a third-party setup action whose moving refs can break
  workflow audits. `rust-toolchain.toml` pins the stable minor version
  and every workflow resolves the channel from that file, so a Rust
  release day can't silently change what required checks run
  (`rust-bump.yml` automates the upgrades; `weekly.yml`'s beta canary
  previews the next release's lints).
- **Least privilege** — every workflow sets `permissions: {}` at the
  top level; each job grants only what it needs, with a comment
  explaining why.
- **Concurrency groups** — PR-triggered workflows group by
  `${{ github.workflow }}-${{ github.ref }}` and cancel superseded PR
  runs; scheduled/release workflows serialize deliberately
  (`cancel-in-progress: false`) because dropped runs lose work.
- **Timeouts** — every job sets `timeout-minutes`.
- **Advisory vs. gating** — checks that report signal without blocking
  are marked `continue-on-error: true`; the tables below note which is
  which.

## On every PR and push to `main`

### `ci.yml` — core correctness

| Job | What it does | Gate |
| --- | --- | --- |
| `fmt` | `cargo fmt --check` | blocks |
| `clippy` | `cargo clippy --all-targets -- -D warnings` on **pinned stable + MSRV 1.91** | blocks |
| `test` | `cargo nextest run --all-targets` + `cargo test --doc` on pinned stable + MSRV | blocks |
| `rustdoc` | `cargo doc` with warnings denied | blocks |
| `generated` | Regenerates `docs/book/src/reference.md` and `llms-full.txt`; fails if they drift. Also runs `check-snippets.py` so a `src/config`-only PR can't break doc snippets while skipping `docs.yml` | blocks |
| `package` | `cargo publish --dry-run --locked` | blocks |
| `deny` | `cargo deny check` — advisories, bans, licenses, sources | blocks |
| `coverage` | `cargo llvm-cov` with a 55% line floor; lcov upload to Codecov (authenticated via `CODECOV_TOKEN`) is **advisory** (a Codecov outage never gates a PR) | blocks |
| `machete` | `cargo machete` — unused dependencies | blocks |
| `semver` | `cargo semver-checks` vs newest `v*` tag — surfaces required-bump signal | **advisory** |
| `zizmor` | Online zizmor audit of all workflow files | blocks |

### `lint.yml` — text/tooling lint

| Job | What it does | Gate |
| --- | --- | --- |
| `markdownlint` | `markdownlint-cli2` on all docs (`.markdownlint.json`) | blocks |
| `typos` | `crate-ci/typos` spell check (`_typos.toml`) | blocks |
| `actionlint` | Workflow syntax + embedded shellcheck on run blocks | blocks |
| `shellcheck` | `shellcheck -S warning` over every tracked `*.sh` | blocks |
| `gitleaks` | Secret scanning on the PR diff | blocks |
| `dependency-review` | New/changed deps scanned for known vulns | blocks |
| `changelog` | Fails if `src/` changed without a `CHANGELOG.md` entry | blocks |

### `docker.yml` — container gate

Builds `Dockerfile` → scans the image with Trivy (SARIF to code
scanning; fails on fixable HIGH/CRITICAL) and runs informational
`trivy config` on both shipped Dockerfiles. The heavy steps are gated
on Docker-relevant changes (deps, packaging, toolchain — deliberately
not `src/`: musl-specific compile breakage in pure-Rust code is
near-zero probability, and `release.yml` builds the real image anyway);
unaffected PRs and merge groups report green in seconds.

### `codeql.yml` — CodeQL

`security-and-quality` query suite on PRs, pushes, and weekly
(Wednesday 04:15 UTC). SARIF uploads feed the Security tab.

### `cflite_pr.yml` — PR fuzz smoke

ClusterFuzzLite builds the fuzz harnesses (~7 min, cached) and runs a
300-second fuzzing budget under the address sanitizer (the only one
Rust fuzz targets support). Seeds from the `corpus` storage branch —
known-crashing and interesting inputs are replayed before mutation, so
corpus replay is free inside the existing run.

### `cflite_build.yml` — fuzz build health

On every push: builds the fuzz harnesses with sanitizers so a broken
fuzz build is caught before the PR smoke or batch run finds it.

### `docs.yml` — mdbook

Builds the book on PRs (catches broken docs); deploys to GitHub Pages
on pushes to `main`.

### `codspeed.yml` — perf regression

Runs `benches/hot_paths.rs` via `cargo codspeed` on every PR in
**simulation mode** — instruction-count measurement that's
deterministic on shared runners, so small regressions surface as
signal rather than walltime noise. The benches cover the per-request
pipeline end to end: path normalization, host + route matching
(first-try hit, condition-rejection climb, regex fallback, query
conditions), client-IP resolution, upstream pick, cache key + RAM hit,
forwarded-header rewrite, response decoration (security headers,
compression negotiation), request-ID generation, plus config parsing
as a control. Results post as a CodSpeed check +
comment; tracked over time at codspeed.io. Requires the CodSpeed
GitHub App installed on the repo; public repos need no token.

### Devin Review — AI review

Not a workflow — Devin's GitHub App ignores `/devin review` comments
from `github-actions[bot]` (bot senders are filtered to prevent
trigger loops), so a comment-posting workflow can't drive it.
Auto-review is configured server-side instead: **Devin → Settings →
Review → add repo + trigger rules** (on-create / on-ready /
every-push). Manual `/devin review` comments from a human also work.

## Scheduled

| Workflow | Cadence | Job |
| --- | --- | --- |
| `cflite_batch.yml` | daily 03:17 UTC | Long fuzz batch; pushes evolved corpus to the `corpus` branch |
| `cflite_cron.yml` | Sunday 05:31 UTC | Corpus pruning + minimization; coverage report to `coverage` branch |
| `soak.yml` | Sunday 04:00 UTC | `cargo test --test fault -- --ignored` — long-running fault tests |
| `mutants.yml` | Wednesday 05:20 UTC | `cargo-mutants --shuffle --test-tool=nextest`, 90-min in-job cap (timeboxes itself so results always post); **advisory** — run summary links every survivor to its mutated line and unions `missed.txt` across recent sweeps; archives `mutants.out/` |
| `weekly.yml` | Tuesday 06:10 UTC | `cargo nextest run --release` (gated) + full suite on nightly (advisory) + `beta-lints` canary: fmt/clippy/rustdoc on the beta toolchain — not advisory, so a red weekly run is the ~6-week early warning that the next stable will need lint fixes |
| `rust-bump.yml` | Thursday 05:50 UTC | Compares the `rust-toolchain.toml` pin with the latest stable; opens (at most one) one-line bump PR. CI validates the PR — lint failures there are the pin working as designed |
| `links.yml` | Monday 06:45 UTC | `lychee` link check across docs (`lychee.toml`) |
| `scorecard.yml` | Monday 06:30 UTC + pushes | OpenSSF Scorecard → SARIF + public badge API |
| `codeql.yml` | Wednesday 04:15 UTC | Scheduled re-analysis (results persist between PRs) |

## Release pipeline

The release flow is: `bump.yml` → `dev → main` PR → merge → `tag.yml`
detects the version bump → pushes `vX.Y.Z` with `RELEASE_PAT` → the
tag push fires `release.yml`.

- **`bump.yml`** — `workflow_dispatch`: bumps `Cargo.toml`, regenerates
  docs, pushes the release commit to `dev`, opens + auto-merges the
  `dev → main` PR. Serialized — concurrent dev-branch pushes conflict.
- **`tag.yml`** — on push to `main`: diffs `Cargo.toml` version HEAD vs
  first parent; when it changed, requires a matching `CHANGELOG.md`
  section, then creates and pushes the annotated `vX.Y.Z` tag
  authenticated with `RELEASE_PAT` — a `GITHUB_TOKEN` push would never
  trigger `release.yml`.
- **`release.yml`** — on `v*` tag push only (no manual dispatch):
  - `build`: static musl binaries (`x86_64` + `aarch64`) via `cross`,
    wrapped by `cargo-auditable` (`Cross.toml` installs a pinned,
    sha256-verified copy in the build containers) — binaries embed a
    `.dep-v0` section so `cargo audit bin` can scan the shipped
    artifact itself.
  - `sbom`: CycloneDX SBOM generation.
  - `release`: cosign keyless signing (OIDC), SLSA provenance
    attestation, GitHub release publication — runs under
    `harden-runner` egress auditing.
  - `image`: multi-arch GHCR image build/push — also `harden-runner`.
    The mutable `latest` tag is only published when the release tag is
    the newest non-prerelease `v*`, so concurrent/older releases can't
    regress it.
  - Concurrency is per-tag (`release-<tag>`): same-tag reruns
    serialize, different tags run in parallel without queue-drops.
- **Dependabot** — action/Cargo bumps (`.github/dependabot.yml`).
  `dependabot-automerge.yml` enables auto-merge on minor/patch PRs as
  they open (fail-closed: majors and ambiguous metadata never qualify),
  so green routine bumps queue and merge without maintainer time;
  requires "Allow auto-merge" in repo settings.

## Manual only

- **`bench.yml`** — `workflow_dispatch`; installs `wrk`/`nginx`, runs
  `bench/run.sh` for 15s, uploads `bench/results.*`.

## Deliberately not (yet) covered

- **End-to-end throughput regression** — `hot_paths` covers per-request
  work but not wrk-level throughput; a base-vs-head `bench/run.sh`
  compare remains the candidate if that's ever needed.
- **Sanitizers/Miri on the main crate** — one sanctioned `unsafe`
  (mmap); fuzzers already run under ASan/UBSan.
- **Kani model checking** — evaluated 2026-11: `#[kani::proof]`
  harnesses verify real code but every security-relevant target here
  is `&str`-based, and std `str`/`String`/`memchr` machinery makes
  CBMC's solver cost minutes-to-never per harness even on *concrete*
  inputs (measured: empty proof = 0.02s, `parent_prefix("/a/b/c")` =
  44s with `#[kani::unwind(8)]`, `normalize_path`/`parse_range`
  harnesses > 15–20 min unsolved at 19–41 byte inputs — a documented
  Kani limitation the verify-rust-std effort also hits). The pilot did
  catch one real bug (`encoding_quality` escaping its documented
  0–1000 range), whose invariants now live as proptests. Revisit for
  scalar-only modules (no `&str`/`String`/`Instant`/`HashMap`) or when
  `-Z synthesize-loop-contracts` ships in a release bundle (missing
  `goto-synthesizer` in 0.68).
- **`cargo vet`, `loom`, `minimal-versions`, Semgrep, hadolint, taplo**
  — real gains but high maintenance or marginal over existing coverage.

## Merge model

Repo settings, not workflows:

- **Required checks** — the "Sanity" ruleset marks the gating jobs
  above as required so "blocks" means blocks.
- **Merge queue (dormant)** — the four required-check workflows
  (`ci.yml`, `lint.yml`, `codeql.yml`, `docker.yml`) declare
  `merge_group` so they're ready if a queue is ever enabled: GitHub
  only offers `Require merge queue` on org-owned repos / Enterprise
  Cloud, not user-owned repos like this one. PR-diff-scoped jobs
  (`dependency review`, `changelog updated`) skip inside merge groups —
  they already ran on the PR itself. `docker.yml`'s diff gate treats
  `merge_group` as always-build.
