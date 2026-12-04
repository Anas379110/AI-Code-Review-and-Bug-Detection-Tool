# AI Code Review & Bug Detection Tool
**AI Code Review & Bug Detection Tool** · Classification: Software Engineering

## Overview
A web service that reviews source code and public GitHub pull requests for
security vulnerabilities, bugs, style problems and leaked secrets, then scores
each review from 0–100 with a letter grade. Findings cite the exact line, why
it is a problem, and a concrete fix.

The analysis engine is a deterministic rule engine: AST-based checks for
Python (20 rules), pattern checks for JavaScript/TypeScript (10 rules) and a
language-independent secrets scanner (6 patterns). No submitted code leaves
the service.

## Features
- **Paste-and-review** for Python and JavaScript/TypeScript code.
- **GitHub pull request review**: paste a public PR URL; the service fetches
  the changed files through the GitHub REST API and reviews each one
  (up to 30 files / 200 KB per file).
- **36 checks** across five categories: security, bug, style, performance,
  maintainability — including SQL injection, XSS via innerHTML, hardcoded
  secrets, AWS/GitHub/Slack token detection, pickle/yaml deserialization,
  mutable default arguments, cyclomatic complexity and more.
- **Quality score** (0–100) and grade (A–F) weighted by severity, with
  per-severity and per-category breakdowns.
- **Review history and aggregate metrics** persisted in SQLite.
- **Dockerized**: one Dockerfile, one compose file, GitHub Actions CI running
  the test suite plus a container smoke test on every push.

## Architecture
FastAPI backend serving a JSON API and a vanilla JS dashboard. Analysis runs
in-process (AST + regex engines); reports persist in SQLite. Details in
[ARCHITECTURE.md](./ARCHITECTURE.md); stack in [TECHSTACK.md](./TECHSTACK.md);
decisions in [DECISIONS.md](./DECISIONS.md).

## API
| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | liveness |
| POST | `/api/reviews` | review pasted code `{code, filename?, language?}` |
| POST | `/api/reviews/github` | review a public PR `{pr_url}` |
| GET | `/api/reviews` | review history |
| GET | `/api/reviews/{id}` | one stored report |
| GET | `/api/metrics` | aggregate review metrics |

## Run locally
```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
# open http://127.0.0.1:8000
```

## Run with Docker
```bash
docker compose up --build
# open http://127.0.0.1:8000
```

## Tests
```bash
pytest -q   # 40 tests: analyzers, engine, API, storage
```

## Configuration
| Variable | Default | Purpose |
| --- | --- | --- |
| `DB_PATH` | `./data/reviews.db` | SQLite location |
| `GITHUB_TOKEN` | unset | optional; raises the GitHub API rate limit for PR reviews |

## Role
Software Engineer: architecture design, building core components, testing,
deployment, and automation.

## Future development
- Optional LLM-assisted explanations and auto-fix suggestions (interface
  prepared; activates when a model API key is configured).
- GitHub App / webhook mode for automatic PR checks.
- Additional languages (Go, Java) via the analyzer plugin interface.
- SARIF export for CI integration.
