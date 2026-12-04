import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import main, storage  # noqa: E402
from app.github_client import parse_pr_url  # noqa: E402


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "reviews.db"))
    return TestClient(main.app)


def test_health(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_create_review_and_fetch_it(client):
    resp = client.post("/api/reviews", json={"code": "value = eval(x)\n", "filename": "app.py"})
    assert resp.status_code == 201
    data = resp.json()
    assert data["score"] == 80
    assert data["language"] == "python"
    assert data["findings"][0]["rule_id"] == "PY001"

    detail = client.get(f"/api/reviews/{data['id']}")
    assert detail.status_code == 200
    assert detail.json()["report"]["score"] == 80

    listing = client.get("/api/reviews").json()["reviews"]
    assert len(listing) == 1
    assert listing[0]["target"] == "app.py"


def test_review_rejects_empty_code(client):
    resp = client.post("/api/reviews", json={"code": ""})
    assert resp.status_code == 422


def test_metrics_aggregate(client):
    client.post("/api/reviews", json={"code": "eval(a)\n"})
    client.post("/api/reviews", json={"code": "print('clean')\n", "filename": "ok.py"})
    metrics = client.get("/api/metrics").json()
    assert metrics["total_reviews"] == 2
    assert metrics["by_severity"]["critical"] == 1
    assert metrics["avg_score"] == 90.0


def test_missing_review_is_404(client):
    assert client.get("/api/reviews/999").status_code == 404


def test_github_review_rejects_bad_url(client):
    resp = client.post("/api/reviews/github", json={"pr_url": "https://example.com/not-a-pr"})
    assert resp.status_code == 422


def test_github_review_happy_path(client, monkeypatch):
    from app import github_client

    def fake_fetch(owner, repo, number, token=None):
        return [
            {"filename": "service.py", "content": "import subprocess\nsubprocess.run(c, shell=True)\n"},
            {"filename": "ui.js", "content": "el.innerHTML = data;\n"},
        ]

    monkeypatch.setattr(github_client, "fetch_pr_files", fake_fetch)
    resp = client.post(
        "/api/reviews/github",
        json={"pr_url": "https://github.com/octocat/hello-world/pull/42"},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["target"] == "octocat/hello-world#42"
    assert data["finding_count"] == 2
    assert len(data["files"]) == 2
    rule_ids = {f["rule_id"] for f in data["findings"]}
    assert {"PY002", "JS002"} <= rule_ids


def test_parse_pr_url():
    assert parse_pr_url("https://github.com/o/r/pull/7") == ("o", "r", 7)
    assert parse_pr_url("https://github.com/o/r/pull/7/") == ("o", "r", 7)
    assert parse_pr_url("https://github.com/o/r/issues/7") is None
    assert parse_pr_url("not a url") is None


def test_index_page_served(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "AI Code Review" in resp.text
