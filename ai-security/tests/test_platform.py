from pathlib import Path
import sys

import pytest
from fastapi.testclient import TestClient
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import main


class Response:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


def telemetry(value, flag="DENY", source="test-client"):
    return {
        "metric": {"response_flags": flag, "source_workload": source,
                   "destination_workload": "security-demo-api",
                   "connection_security_policy": "mutual_tls"},
        "value": [0, str(value)],
    }


def mock_prom(monkeypatch, result):
    monkeypatch.setattr(main.requests, "get", lambda *args, **kwargs:
        Response({"status": "success", "data": {"result": result}}))


def test_health_and_dashboard():
    client = TestClient(main.app)
    assert client.get("/health").json()["status"] == "healthy"
    page = client.get("/")
    assert page.status_code == 200
    assert "Cloud Native Secure" in page.text


def test_demo_is_explicit_without_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Demo must not use the network")
    monkeypatch.setattr(main.requests, "get", forbidden)
    demo = TestClient(main.app).get("/demo/evidence").json()
    assert demo["mode"] == "synthetic_demo"
    assert demo["prometheus_status"] == "not_queried"
    assert sum(e["denied_connections"] for e in demo["findings"]) == 21


def test_prometheus_filters_invalid_and_sorts(monkeypatch):
    mock_prom(monkeypatch, [telemetry(2), telemetry("NaN"),
                           telemetry(0), telemetry(9), telemetry(-1),
                           telemetry(11, "ALLOW"), None])
    evidence = TestClient(main.app).get("/evidence/denied-connections").json()["findings"]
    assert [x["denied_connections"] for x in evidence] == [9, 2]


def test_empty_evidence_does_not_call_model(monkeypatch):
    mock_prom(monkeypatch, [])
    monkeypatch.setattr(main.requests, "post", lambda *a, **k: pytest.fail("LLM called"))
    response = TestClient(main.app).post("/ai/analyze-denied-connections")
    assert response.status_code == 200
    assert response.json()["findings"] == []


def test_prometheus_unavailable_returns_502(monkeypatch):
    def unavailable(*a, **kw):
        raise requests.ConnectionError()
    monkeypatch.setattr(main.requests, "get", unavailable)
    assert TestClient(main.app).get("/evidence/denied-connections").status_code == 502


def test_invalid_prometheus_response(monkeypatch):
    monkeypatch.setattr(main.requests, "get", lambda *a, **kw: Response({"status": "success", "data": None}))
    assert TestClient(main.app).get("/evidence/denied-connections").status_code == 502


def test_ollama_timeout_is_reported(monkeypatch):
    mock_prom(monkeypatch, [telemetry(1)])
    def timeout(*a, **kw):
        raise requests.Timeout()
    monkeypatch.setattr(main.requests, "post", timeout)
    assert TestClient(main.app).post("/ai/analyze-denied-connections").status_code == 504


def test_llm_malformed_response_is_rejected(monkeypatch):
    mock_prom(monkeypatch, [telemetry(1)])
    monkeypatch.setattr(main.requests, "post", lambda *a, **kw: Response({"response": "not json"}))
    assert TestClient(main.app).post("/ai/analyze-denied-connections").status_code == 502


def test_ai_limit_and_evidence_grounding(monkeypatch):
    mock_prom(monkeypatch, [telemetry(n) for n in range(1, 6)])
    calls = []
    def model(*a, **kw):
        calls.append(kw["json"])
        return Response({"response": '{"finding":"breach","severity":"CRITICAL","security_control":"none","impact":"breach","recommended_action":"disable","confidence":"HIGH"}'})
    monkeypatch.setattr(main.requests, "post", model)
    result = TestClient(main.app).post("/ai/analyze-denied-connections").json()
    assert result["available_series"] == 5
    assert result["assessed_series"] == len(calls) == 3
    assert result["findings"][0]["severity"] == "LOW"
    assert "does not establish" in result["findings"][0]["impact"]
    assert "authorized review" in result["findings"][0]["recommended_action"]


def test_http_requires_explicit_lab_opt_in(monkeypatch):
    monkeypatch.setenv("PROMETHEUS_URL", "http://localhost:9090")
    monkeypatch.delenv("CNS_ALLOW_LOCAL_HTTP", raising=False)
    with pytest.raises(RuntimeError, match="use HTTPS"):
        main.configured_endpoint("PROMETHEUS_URL", "https://localhost:9090", {"localhost"})


def test_lab_http_only_allows_trusted_hosts(monkeypatch):
    monkeypatch.setenv("CNS_ALLOW_LOCAL_HTTP", "true")
    monkeypatch.setenv("PROMETHEUS_URL", "http://localhost:9090")
    assert main.configured_endpoint("PROMETHEUS_URL", "https://localhost:9090", {"localhost"}) == "http://localhost:9090"
    monkeypatch.setenv("PROMETHEUS_URL", "http://example.com:9090")
    with pytest.raises(RuntimeError, match="use HTTPS"):
        main.configured_endpoint("PROMETHEUS_URL", "https://localhost:9090", {"localhost"})
