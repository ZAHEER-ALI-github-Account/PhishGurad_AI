"""Tests for the system routes: root, health and the lab catalog."""

import pytest
from fastapi.testclient import TestClient

from app.main import app

LAB_FIELDS = {"number", "title", "objectives", "feature", "section", "phase"}
SECTIONS = {
    "Overview", "AI Threat Scanner", "Email & URL Security", "Cryptography Center",
    "Network Security", "Digital Security", "Risk Assessment", "Security Reports", "Settings",
}


@pytest.fixture(scope="module")
def client():
    # Using the client as a context manager runs the app's startup (table creation).
    with TestClient(app) as test_client:
        yield test_client


def test_root_returns_message(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {"message": "PhishGuard AI API running"}


def test_health_returns_ok(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["api"] == "ok"
    assert body["database"] == "ok"


def test_labs_returns_13_items(client):
    response = client.get("/api/labs")
    assert response.status_code == 200
    labs = response.json()
    assert len(labs) == 13
    assert [lab["number"] for lab in labs] == list(range(1, 14))
    for lab in labs:
        assert set(lab) == LAB_FIELDS
        assert lab["objectives"]
        assert lab["section"] in SECTIONS
        assert all(0 <= phase <= 15 for phase in lab["phase"])


def test_lab_5_is_caesar(client):
    response = client.get("/api/labs/5")
    assert response.status_code == 200
    assert "Caesar" in response.json()["title"]


@pytest.mark.parametrize("number", [0, 14, 99])
def test_unknown_lab_returns_404(client, number):
    response = client.get(f"/api/labs/{number}")
    assert response.status_code == 404
    assert "detail" in response.json()


def test_docs_and_openapi_available(client):
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").json()["info"]["title"] == "PhishGuard AI"


def test_cors_allows_frontend_origin(client):
    response = client.options(
        "/api/health",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"},
    )
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
