# Architectural Decisions — AI Code Review & Bug Detection Tool

## ADR 01: Deterministic rule engine instead of a trained model

**Context:** The tool must give a correct, explainable verdict on every
review, run inside a free hosting tier, and never send user code to a third
party.

**Decision:** The analysis engine is a deterministic rule engine: AST checks
for Python, conservative patterns for JavaScript, and a secrets scanner.

**Why:** Every finding is reproducible and carries an exact line, reason and
fix; the engine has no model download, no GPU and no per-call cost; nothing
leaves the service.

**Trade-off:** A rule engine cannot judge intent the way a model can. The
analyzer interface isolates each language, so an LLM-assisted explanation
layer can be added later without touching the engine (listed under future
development).

## ADR 02: Stdlib-only GitHub integration

**Context:** PR review needs the GitHub REST API, but the service should stay
dependency-light.

**Decision:** `urllib` with explicit timeouts, caps (30 files / 200 KB) and
typed errors; optional `GITHUB_TOKEN` from the environment.

**Why:** No SDK weight, no credential requirement for public PRs, and clear
failure modes (404 → not found, 403 → rate limit).

**Trade-off:** Pagination beyond 100 files and GraphQL are not implemented;
acceptable for the review unit of one PR.

## ADR 03: SQLite for review history

**Context:** History and metrics need persistence that survives restarts on
free hosting.

**Decision:** SQLite via the standard library, path from `DB_PATH`, schema
created on connect.

**Why:** Zero infrastructure, transactional enough for a single-writer
service, and the storage module isolates a future swap to a client-server
database.

**Trade-off:** Single-writer concurrency only; fine at this scale.

## ADR 04: Docker + GitHub Actions CI with a container smoke test

**Context:** Identical runtime for development, CI and deployment, and proof
that the shipped container actually serves.

**Decision:** One Dockerfile, one compose file, and a CI pipeline that runs
the 40-test suite, builds the image, boots it, and asserts `/api/health`, a
sample review and the dashboard all respond.

**Why:** "Tested" means the exact artifact that deploys was exercised, not
only the source tree.

**Trade-off:** CI takes a couple of minutes longer than unit tests alone.
