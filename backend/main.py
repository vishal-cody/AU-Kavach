import json
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from uuid import uuid4

from fastapi import FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from demo_data import seed
from intelligence import copilot, findings, graph, ingest
from repository import Repository, now
from provider import rank_citations


class ScopeInput(BaseModel):
    value: str = Field(min_length=1, max_length=150)


class Decision(BaseModel):
    decision: Literal["Confirm", "Mark Out of Scope", "Monitor Only"]


class Query(BaseModel):
    query: str = Field(min_length=1, max_length=600)


class ExceptionInput(BaseModel):
    reason: str = Field(min_length=5, max_length=400)


def create_app(database=None):
    repo = Repository(database or os.getenv("AU_KAVACH_DB", str(Path(__file__).with_name("kavach.sqlite3"))))

    @asynccontextmanager
    async def lifespan(app):
        with repo.transaction() as db:
            repo.initialize(db)
            seed(db)
        yield

    app = FastAPI(title="AU-Kavach", lifespan=lifespan)

    def required(db, kind, key):
        item = repo.get(db, kind, key)
        if item is None:
            raise HTTPException(404, f"{kind.title()} not found.")
        return item

    def get_finding(db, key):
        item = next((item for item in findings(db) if item["id"] == key), None)
        if item is None:
            raise HTTPException(404, "Finding not found.")
        return item

    @app.get("/api/overview")
    def overview():
        with repo.transaction() as db:
            assets = [a for a in repo.list(db, "asset") if a["status"] != "Out of Scope"]
            asset_ids = {a["id"] for a in assets}
            apis = [a for a in repo.list(db, "api") if a["asset_id"] in asset_ids]
            active = [f for f in findings(db) if f["verdict"] in {"Confirmed", "Potential"} and not f["exception"]]
            return dict(total_assets=len(assets), shadow_assets=sum(a["status"] == "Candidate" for a in assets),
                        exposed_non_prod=sum(a["environment"] in {"UAT", "QA", "Development", "Testing", "Sandbox"} for a in assets),
                        undocumented_apis=sum(a["docs"] == "Undocumented" for a in apis),
                        critical_risks=sum(f["severity"] == "Critical" for f in active),
                        vendor_concentration=sum(len(v["consumers"]) > 1 for v in repo.list(db, "vendor")),
                        **required(db, "settings", "demo"))

    @app.get("/api/scopes")
    def scopes():
        with repo.transaction() as db:
            return repo.list(db, "scope")

    @app.post("/api/scopes", status_code=201)
    def add_scope(body: ScopeInput):
        value = body.value.strip().lower()
        with repo.transaction() as db:
            if repo.get(db, "scope", value):
                raise HTTPException(409, "This seed already exists.")
            if not re.fullmatch(r"(?:[a-z0-9-]+\.)*demo-bank\.example|cloud-acct-demo-[a-z0-9-]+|github\.com/demo-bank/[a-z0-9._-]+", value):
                raise HTTPException(422, "Use a demo-bank.example hostname or a fictional demo account or repository.")
            item = dict(id=value, value=value)
            repo.put(db, "scope", item)
            repo.audit(db, "Scope seed added", value)
            return item

    @app.get("/api/assets")
    def assets(status: str = "", environment: str = "", criticality: str = "", q: str = ""):
        with repo.transaction() as db:
            return [a for a in repo.list(db, "asset")
                    if all(not value or a[key].casefold() == value.casefold()
                           for key, value in (("status", status), ("environment", environment), ("criticality", criticality)))
                    and q.casefold() in a["host"].casefold()]

    @app.get("/api/evidence/{key}")
    def evidence(key: str):
        with repo.transaction() as db:
            return required(db, "evidence", key)

    @app.get("/api/assets/{key}/evidence")
    def asset_evidence(key: str):
        with repo.transaction() as db:
            item = required(db, "asset", key)
            return dict(item, evidence=[required(db, "evidence", item["evidence_id"])])

    @app.post("/api/assets/{key}/decision")
    def decide(key: str, body: Decision):
        with repo.transaction() as db:
            item = required(db, "asset", key)
            status = {"Confirm": "Confirmed", "Mark Out of Scope": "Out of Scope", "Monitor Only": "Monitor Only"}[body.decision]
            if item["status"] == status:
                return item
            if item["status"] not in {"Candidate", "Monitor Only"}:
                raise HTTPException(409, "This asset is no longer awaiting ownership review.")
            item["status"] = status
            if status == "Confirmed":
                item["owner"] = "Payments Engineering"
            repo.put(db, "asset", item)
            repo.audit(db, "Asset ownership decision", f"{item['host']} → {status}")
            return item

    @app.get("/api/apis")
    def apis(undocumented: bool = False):
        with repo.transaction() as db:
            scope = {a["id"] for a in repo.list(db, "asset") if a["status"] != "Out of Scope"}
            return [a for a in repo.list(db, "api") if a["asset_id"] in scope and (not undocumented or a["docs"] == "Undocumented")]

    @app.get("/api/supply-chain")
    def supply_chain():
        with repo.transaction() as db:
            return dict(packages=repo.list(db, "package"), vendors=repo.list(db, "vendor"))

    @app.post("/api/sboms")
    async def upload_sbom(file: UploadFile = File(...)):
        raw = await file.read(2_000_001)
        if len(raw) > 2_000_000:
            raise HTTPException(413, "Upload limit is 2 MB.")
        try:
            payload = json.loads(raw)
            with repo.transaction() as db:
                return ingest(db, payload)
        except (ValueError, RecursionError):
            raise HTTPException(422, "Upload a valid JSON SBOM.") from None

    @app.post("/api/sboms/sample")
    def sample_sbom():
        with repo.transaction() as db:
            return ingest(db, json.loads(Path(__file__).with_name("sample_sbom_cyclonedx.json").read_text(encoding="utf-8")))

    @app.get("/api/findings")
    def list_findings():
        with repo.transaction() as db:
            return findings(db)

    @app.post("/api/findings/{key}/exception", status_code=201)
    def except_finding(key: str, body: ExceptionInput):
        with repo.transaction() as db:
            get_finding(db, key)
            reason = body.reason.strip()
            if len(reason) < 5:
                raise HTTPException(422, "Record a reason for the exception.")
            if repo.get(db, "exception", key):
                raise HTTPException(409, "This finding already has an approved exception.")
            item = dict(id=key, reason=reason, timestamp=now())
            repo.put(db, "exception", item)
            repo.audit(db, "Risk exception approved", f"{key}: {reason}")
            return item

    @app.get("/api/graph")
    def whole_graph():
        with repo.transaction() as db:
            return graph(db)

    @app.get("/api/graph/{key:path}")
    def entity_graph(key: str):
        with repo.transaction() as db:
            data = graph(db)
            if not any(node["id"] == key for node in data["nodes"]):
                raise HTTPException(404, "Graph entity not found.")
            edges = [edge for edge in data["edges"] if key in (edge["source"], edge["target"])]
            keys = {key} | {edge[side] for edge in edges for side in ("source", "target")}
            return dict(nodes=[node for node in data["nodes"] if node["id"] in keys], edges=edges)

    @app.get("/api/changes")
    def changes():
        with repo.transaction() as db:
            return sorted(repo.list(db, "change"), key=lambda event: event["timestamp"], reverse=True)

    @app.get("/api/audit")
    def audit():
        with repo.transaction() as db:
            return repo.audit_log(db)

    @app.post("/api/copilot/query")
    def query(body: Query):
        with repo.transaction() as db:
            result = copilot(db, body.query)
            repo.audit(db, "Copilot queried", "Abstained." if result["abstained"] else "Retrieved cited evidence.")
        result['evidence_citations'] = rank_citations(result['evidence_citations'])
        return result

    @app.get("/api/tickets")
    def tickets():
        with repo.transaction() as db:
            return list(reversed(repo.list(db, "ticket")))

    @app.post("/api/findings/{key}/ticket-draft", status_code=201)
    def draft(key: str):
        with repo.transaction() as db:
            item = get_finding(db, key)
            pending = next((t for t in repo.list(db, "ticket") if t["finding_id"] == key
                            and t["status"] == "Pending Human Approval"), None)
            if pending:
                return pending
            ticket = dict(id="KAV-" + uuid4().hex[:10].upper(), title=item["title"], finding_id=key,
                          severity=item["severity"], status="Pending Human Approval", timestamp=now(),
                          evidence_ids=item["evidence_ids"], services=item["services"], action=item["action"])
            repo.put(db, "ticket", ticket)
            repo.audit(db, "Remediation ticket drafted", ticket["id"])
            return ticket

    @app.post("/api/tickets/{key}/approve")
    def approve(key: str):
        with repo.transaction() as db:
            ticket = required(db, "ticket", key)
            if ticket["status"] == "Pending Human Approval":
                ticket["status"] = "Approved"
                repo.put(db, "ticket", ticket)
                repo.audit(db, "Remediation ticket approved", key)
            return ticket

    return app


app = create_app()

