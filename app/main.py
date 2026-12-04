"""FastAPI application: review API + dashboard static files."""
from __future__ import annotations

import os
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import github_client, storage
from .engine import analyze_code

MAX_CODE_CHARS = 200_000

# extensions the engine can actually analyze; other files are skipped in PR reviews
_SUPPORTED_EXTENSIONS = (".py", ".pyw", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")

app = FastAPI(title="AI Code Review & Bug Detection Tool", version="1.0.0")

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


class CodeReviewRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=MAX_CODE_CHARS)
    language: Optional[str] = None
    filename: Optional[str] = None


class PRReviewRequest(BaseModel):
    pr_url: str = Field(..., min_length=10, max_length=500)


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "ai-code-review", "version": "1.0.0"}


@app.post("/api/reviews", status_code=201)
def create_review(body: CodeReviewRequest):
    report = analyze_code(body.code, body.language, body.filename)
    target = body.filename or "pasted code"
    review_id = storage.save_review("code", target, report)
    return {"id": review_id, "target": target, **report}


@app.post("/api/reviews/github", status_code=201)
def create_github_review(body: PRReviewRequest):
    parsed = github_client.parse_pr_url(body.pr_url)
    if not parsed:
        raise HTTPException(status_code=422, detail="Not a valid GitHub pull request URL.")
    owner, repo, number = parsed
    try:
        files = github_client.fetch_pr_files(owner, repo, number)
    except github_client.GitHubError as exc:
        raise HTTPException(status_code=502, detail=str(exc))

    files = [f for f in files if f["filename"].lower().endswith(_SUPPORTED_EXTENSIONS)]
    if not files:
        raise HTTPException(
            status_code=422,
            detail="This pull request contains no Python or JavaScript/TypeScript files to review.",
        )

    file_reports = []
    total_findings = 0
    worst = 100
    for f in files:
        report = analyze_code(f["content"], filename=f["filename"])
        file_reports.append({"filename": f["filename"], **report})
        total_findings += report["finding_count"]
        worst = min(worst, report["score"])

    summary = {
        "language": "multi",
        "score": worst,
        "grade": "A" if worst >= 90 else "B" if worst >= 80 else "C" if worst >= 70 else "D" if worst >= 60 else "F",
        "lines": sum(r["lines"] for r in file_reports),
        "finding_count": total_findings,
        "by_severity": {
            s: sum(r["by_severity"].get(s, 0) for r in file_reports)
            for s in ("critical", "high", "medium", "low")
        },
        "by_category": {},
        "files": file_reports,
        "findings": [
            {**finding, "file": fr["filename"]}
            for fr in file_reports for finding in fr["findings"]
        ],
    }
    for fr in file_reports:
        for cat, count in fr["by_category"].items():
            summary["by_category"][cat] = summary["by_category"].get(cat, 0) + count

    target = f"{owner}/{repo}#{number}"
    review_id = storage.save_review("github_pr", target, summary)
    return {"id": review_id, "target": target, **summary}


@app.get("/api/reviews")
def reviews(limit: int = 50):
    return {"reviews": storage.list_reviews(min(max(limit, 1), 200))}


@app.get("/api/reviews/{review_id}")
def review_detail(review_id: int):
    review = storage.get_review(review_id)
    if not review:
        raise HTTPException(status_code=404, detail="Review not found.")
    return review


@app.get("/api/metrics")
def metrics():
    return storage.aggregate_metrics()


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(os.path.join(_STATIC_DIR, "index.html"))


app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")
