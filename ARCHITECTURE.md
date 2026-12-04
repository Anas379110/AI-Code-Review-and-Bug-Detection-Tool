# Architecture — AI Code Review & Bug Detection Tool

## Overview
A single containerized service: a FastAPI application that exposes a JSON API
and serves a static dashboard. All analysis runs in-process; reports persist
in SQLite. The design goal is a review that returns in milliseconds with zero
external dependencies, plus one optional integration (the GitHub REST API)
for pull request reviews.

## Components
- **API layer** (`app/main.py`): request validation (pydantic), routing, and
  static file serving. Endpoints for pasted-code reviews, PR reviews,
  history, single reports, metrics and health.
- **Review engine** (`app/engine.py`): language detection (filename first,
  content second), analyzer dispatch, deduplication, severity-weighted
  scoring (critical −20, high −10, medium −5, low −2, floored at 0) and
  grade mapping (A ≥ 90 … F < 60).
- **Analyzers** (`app/analyzers/`):
  - `python_ast.py` — 20 checks over the parsed AST (never executes code):
    eval/exec, shell=True, pickle/yaml deserialization, disabled TLS
    verification, weak hashes, SQL string interpolation, hardcoded secrets,
    mutable defaults, bare/swallowing excepts, return-in-finally, None
    comparisons, complexity, unused imports, TODO markers, syntax errors.
  - `javascript.py` — 10 conservative line patterns: eval, innerHTML,
    document.write, loose equality, var, console.log, token in localStorage,
    string setTimeout, TODO markers.
  - `secrets_scan.py` — 6 language-independent credential patterns
    (AWS keys, private key blocks, GitHub/Slack tokens, secret-named
    assignments). Matches are reported without quoting the secret value.
- **GitHub client** (`app/github_client.py`): validates PR URLs, fetches the
  changed-file list and each file's content at the PR head (stdlib HTTP,
  optional `GITHUB_TOKEN`), with caps of 30 files / 200 KB per file and a
  diff-based fallback when raw content is unavailable.
- **Storage** (`app/storage.py`): SQLite table of review reports plus
  aggregate metric queries. Location via `DB_PATH`.
- **Dashboard** (`app/static/`): dependency-free HTML/CSS/JS: paste or PR
  input, severity-filtered findings table, score gauge, severity chips,
  history with one-click report reload.

## Data flow
1. Client posts code or a PR URL.
2. (PR path) the GitHub client downloads the changed files.
3. The engine runs the matching analyzers plus the secrets scanner.
4. Findings are deduplicated, sorted by line, scored and graded.
5. The report is stored in SQLite and returned to the client.

## Failure behavior
- Unparseable Python produces a critical `PY000` syntax-error finding instead
  of a crash; the secrets scan and TODO scan still run.
- GitHub failures surface as 502 with a precise reason (not found, rate
  limited, unreachable); invalid PR URLs are rejected with 422.
- Oversized files and long file lists are capped, so a huge PR cannot stall
  the service.

## Scalability
Stateless analysis with a tiny write per review; horizontal scaling behind a
load balancer works by moving `DB_PATH` to shared storage or swapping the
storage module for a client-server database (the module boundary isolates
this change).
