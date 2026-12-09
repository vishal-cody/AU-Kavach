import socket
import sqlite3

import pytest
from fastapi.testclient import TestClient

from main import create_app
from risk_service import score


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.delenv('OPENAI_API_KEY', raising=False)
    monkeypatch.delenv('GEMINI_API_KEY', raising=False)
    db = tmp_path / "demo.sqlite3"
    with TestClient(create_app(str(db))) as http:
        yield http, db


def test_missing_factor_normalization():
    result = score({"CVSS": .8, "Exploit signal": 1}, 96)
    assert (result["score"], result["confidence"]) == (90, 48)
    assert sum(f["weight"] for f in result["factors"]) == pytest.approx(1)
    assert score({}, 96)["score"] is None


def test_passive_mode(client, monkeypatch):
    http, _ = client

    def forbid(*args, **kwargs):
        raise AssertionError("Unexpected outbound connection")

    monkeypatch.setattr(socket.socket, "connect", forbid)
    monkeypatch.setattr(socket, "getaddrinfo", forbid)
    assert http.get("/api/assets").status_code == 200
    assert http.get("/api/graph").status_code == 200
    assert http.get("/api/overview").json()["active_probes_sent"] == 0
    assert http.post("/api/scopes", json={"value": "real-target.com"}).status_code == 422


def test_sbom_ingestion_changes_graph_and_recovers_advisory(client):
    http, database = client
    with sqlite3.connect(database) as db:
        db.execute("DELETE FROM records WHERE kind='package' AND id LIKE '%log4j%'")
    assert "CVE-2021-44228" not in {row["id"] for row in http.get("/api/findings").json()}
    result = http.post("/api/sboms/sample").json()
    assert result["added"] == 2
    finding = next(row for row in http.get("/api/findings").json() if row["id"] == "CVE-2021-44228")
    assert (finding["score"], finding["confidence"]) == (94, 96)
    assert any(node["id"] == finding["id"] for node in http.get("/api/graph").json()["nodes"])
    assert http.post("/api/sboms/sample").json()["duplicate"] is True


def test_approval_and_append_only_audit(client):
    http, database = client
    response = http.post("/api/assets/uat/decision", json={"decision": "Confirm"})
    assert response.json()["status"] == "Confirmed"
    assert http.get("/api/overview").json()["shadow_assets"] == 0
    ticket = http.post("/api/findings/CVE-2021-44228/ticket-draft").json()
    assert ticket["status"] == "Pending Human Approval"
    assert http.post(f"/api/tickets/{ticket['id']}/approve").json()["status"] == "Approved"
    actions = {item["action"] for item in http.get("/api/audit").json()}
    assert {"Asset ownership decision", "Remediation ticket approved"} <= actions
    with sqlite3.connect(database) as db, pytest.raises(sqlite3.IntegrityError):
        db.execute("DELETE FROM audit")


def test_copilot_evidence_and_abstention(client):
    http, _ = client
    result = http.post("/api/copilot/query", json={"query": "Which services depend on QuickKYC Demo or log4j-core?"}).json()
    assert "Customer onboarding" in result["answer"]
    assert result["evidence_citations"]
    for citation in result["evidence_citations"]:
        assert http.get(f"/api/evidence/{citation['id']}").json() == citation
    result = http.post("/api/copilot/query", json={"query": "What is the password for unrelated.example?"}).json()
    assert result["abstained"] and result["unknowns"] and not result["evidence_citations"]

def test_rejected_asset_leaves_active_surface(client):
    http, _ = client
    assert http.get("/api/assets", params={"environment": "UAT"}).json()[0]["status"] == "Candidate"
    assert http.post("/api/assets/uat/decision", json={"decision": "Mark Out of Scope"}).status_code == 200
    assert all(row["asset_id"] != "uat" for row in http.get("/api/apis").json())
    assert all(row["id"] != "uat-exposure" for row in http.get("/api/findings").json())
    assert all(row["id"] != "uat" for row in http.get("/api/graph").json()["nodes"])


def test_spdx_upload_records_dependency_and_keeps_vex_suppression(client):
    import json

    http, _ = client
    purl = "pkg:pypi/demo-helper@1.0.0"
    doc = {"spdxVersion": "SPDX-2.3", "documentDescribes": ["SPDXRef-App"],
           "packages": [{"SPDXID": "SPDXRef-Package", "externalRefs": [
               {"referenceType": "purl", "referenceLocator": purl}]}],
           "relationships": [{"spdxElementId": "SPDXRef-App", "relationshipType": "DEPENDS_ON",
                              "relatedSpdxElement": "SPDXRef-Package"}]}
    response = http.post("/api/sboms", files={"file": ("demo.json", json.dumps(doc), "application/json")})
    assert response.status_code == 200
    assert response.json()["added"] == 1
    package = next(p for p in http.get("/api/supply-chain").json()["packages"] if p["id"] == purl)
    assert package["relationship"] == "Direct"
    lodash = next(f for f in http.get("/api/findings").json() if f["id"] == "CVE-2021-23337")
    assert lodash["verdict"] == "Suppressed / Not Affected"

