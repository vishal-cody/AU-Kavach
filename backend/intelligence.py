import hashlib
import json
import re
from collections import deque
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

from fastapi import HTTPException

from demo_data import APP, PORTAL, CATALOG, SERVICES
from repository import Repository as Repo, now
from risk_service import WEIGHTS, score


def findings(db):
    assets = {item["id"]: item for item in Repo.list(db, "asset")}
    result = []

    def add(key, title, asset_id, evidence_ids, values, verdict, services, action, **details):
        asset = assets[asset_id]
        if asset["status"] == "Out of Scope":
            return
        result.append(dict(id=key, title=title, asset=asset["host"], asset_id=asset_id,
                           evidence_ids=evidence_ids, verdict=verdict, services=services,
                           action=action, exception=Repo.get(db, "exception", key), **details,
                           **score(dict(zip(WEIGHTS, values)), asset["confidence"])))

    for package in Repo.list(db, "package"):
        advisory = CATALOG.get(package["purl"])
        if not advisory:
            continue
        cve, cvss, epss, kev, vex, cert = advisory
        affected = vex == "affected"
        add(cve, f"{package['purl'].split('/')[-1].split('@')[0]} · {cve}", "api",
            [package["evidence_id"], "EV-PACKAGE-IMPACT"], [cvss / 10, 1 if kev else epss, .9, 1, 1, 1],
            "Confirmed" if affected else "Suppressed / Not Affected", SERVICES,
            "Upgrade the component and validate the deployment SBOM." if affected else "Retain the deployment VEX statement.",
            cve=cve, cvss=cvss, epss=epss, kev=kev, vex=vex, cert_in=cert, package=package["purl"])
    verdict = {"Candidate": "Potential", "Confirmed": "Confirmed", "Monitor Only": "Monitoring"}.get(assets["uat"]["status"], "Potential")
    add("uat-exposure", "Public UAT API with no authentication", "uat", ["EV-ASSET-UAT", "EV-API-PAYOUTS"],
        [None, None, 1, .8, .7, 1], verdict, ["Digital payments"], "Confirm ownership and ask Payments Engineering to restrict UAT access.")
    add("legacy-soap", "Undocumented onboarding SOAP API", "api", ["EV-API-SOAP", "EV-SERVICE-MAP"],
        [None, None, .62, 1, .6, .8], "Confirmed", ["Customer onboarding"], "Register the endpoint and review its authentication policy.")
    return sorted(result, key=lambda item: (item["verdict"] not in {"Confirmed", "Potential"},
                                           item["exception"] is not None, -(item["score"] or 0), item["id"]))


def parse_components(payload):
    if not isinstance(payload, dict):
        raise HTTPException(422, "Expected an SBOM JSON object.")
    cyclone = payload.get("bomFormat") == "CycloneDX"
    if not cyclone and not str(payload.get("spdxVersion", "")).startswith("SPDX-"):
        raise HTTPException(422, "Choose CycloneDX or SPDX JSON.")
    entries = payload.get("components" if cyclone else "packages", [])
    if not isinstance(entries, list) or len(entries) > 5000 or any(not isinstance(e, dict) for e in entries):
        raise HTTPException(422, "Expected a list of at most 5,000 component objects.")
    metadata = payload.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    root_id = root.get("bom-ref") if isinstance(root, dict) else None
    described = payload.get("documentDescribes")
    roots = {x for x in [root_id, *(described if isinstance(described, list) else [])] if isinstance(x, str)}
    pairs = []
    relationships = payload.get("dependencies" if cyclone else "relationships")
    for entry in relationships if isinstance(relationships, list) else []:
        if not isinstance(entry, dict):
            continue
        if cyclone:
            targets = entry.get("dependsOn")
            if isinstance(targets, list):
                pairs.extend((entry.get("ref"), target) for target in targets)
        elif entry.get("relationshipType") in {"DEPENDS_ON", "DEPENDENCY_OF"}:
            pair = (entry.get("spdxElementId"), entry.get("relatedSpdxElement"))
            pairs.append(pair if entry["relationshipType"] == "DEPENDS_ON" else pair[::-1])
    direct = {b for a, b in pairs if isinstance(a, str) and isinstance(b, str) and a in roots}
    linked = {b for a, b in pairs if isinstance(a, str) and isinstance(b, str)}
    components = []
    for entry in entries:
        purl = entry.get("purl")
        if not cyclone:
            refs = entry.get("externalRefs")
            purl = next((r.get("referenceLocator") for r in refs if isinstance(r, dict)
                         and r.get("referenceType") == "purl"), None) if isinstance(refs, list) else None
        if not isinstance(purl, str):
            continue
        purl = unquote(purl.strip()).split("?", 1)[0].split("#", 1)[0]
        if not re.fullmatch(r"pkg:[a-z0-9.+-]+/[^\s<>@]+@[^\s<>@]+", purl, re.I):
            continue
        key = entry.get("bom-ref" if cyclone else "SPDXID")
        relation = "Unspecified"
        if isinstance(key, str):
            if key in direct:
                relation = "Direct"
            elif roots and key in linked:
                relation = "Transitive"
        components.append((purl, relation))
    return entries, components


def ingest(db, payload):
    entries, components = parse_components(payload)
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    if prior := Repo.get(db, "upload", digest):
        return dict(prior, duplicate=True)
    timestamp = now()
    added = 0
    for purl, relationship in components:
        if Repo.get(db, "package", purl):
            continue
        evidence_id = "EV-SBOM-" + hashlib.sha256(purl.encode()).hexdigest()[:16].upper()
        advisory = CATALOG.get(purl)
        summary = f"The provided SBOM lists {purl}."
        if advisory:
            summary += f" The local advisory fixture associates {advisory[0]} and deployment VEX {advisory[4]}."
        Repo.put(db, "evidence", dict(id=evidence_id, source="Imported demo SBOM and local advisory catalog",
                                      timestamp=timestamp, summary=summary))
        Repo.put(db, "package", dict(id=purl, purl=purl, relationship=relationship, evidence_id=evidence_id))
        added += 1
    evidence_id = "EV-IMPORT-" + digest[:16].upper()
    summary = f"Received {len(entries)} component records and added {added} versioned packages."
    Repo.put(db, "evidence", dict(id=evidence_id, source="SBOM import", timestamp=timestamp, summary=summary))
    Repo.put(db, "change", dict(id=digest, timestamp=timestamp, title="SBOM snapshot imported",
                                detail=summary, evidence_id=evidence_id))
    Repo.audit(db, "SBOM uploaded", summary)
    result = dict(id=digest, added=added, components=len(entries), evidence_id=evidence_id)
    Repo.put(db, "upload", result)
    return result


def graph(db):
    nodes, edges = {}, []
    apps = {APP: "mobile-app", PORTAL: "portal-app", "Payments UAT": "uat-app"}

    def node(key, label, kind, evidence_id):
        nodes[key] = dict(id=key, label=label, kind=kind, evidence_id=evidence_id)

    def edge(source, target, relation, ev, inferred=False):
        record = Repo.get(db, "evidence", ev)
        edges.append(dict(id=f"{source}:{target}:{relation}", source=source, target=target, relation=relation,
                          edge_type="inferred" if inferred else "observed", evidence_id=ev, timestamp=record["timestamp"]))

    for name, key in apps.items():
        node(key, name, "Application", "EV-SERVICE-MAP")
    for service in SERVICES:
        node(service, service, "Business service", "EV-SERVICE-MAP")
    for app, service in [(apps[APP], s) for s in SERVICES] + [(apps[PORTAL], SERVICES[0]), (apps["Payments UAT"], SERVICES[2])]:
        edge(app, service, "supports", "EV-SERVICE-MAP")
    node("repo", "mobile-api-repo", "Repository", "EV-SERVICE-MAP")
    node("sbom", "Deployment SBOM", "SBOM", "EV-SERVICE-MAP")
    edge(apps[APP], "repo", "built from", "EV-SERVICE-MAP")
    edge("repo", "sbom", "software inventory", "EV-SERVICE-MAP")
    assets = {a["id"]: a for a in Repo.list(db, "asset") if a["status"] != "Out of Scope"}
    for a in assets.values():
        node(a["id"], a["host"], "Asset", a["evidence_id"])
    for endpoint in Repo.list(db, "api"):
        host = endpoint["asset_id"]
        if host not in assets:
            continue
        key, ev = "api-" + endpoint["id"], endpoint["evidence_id"]
        node(key, f"{endpoint['protocol']} /{endpoint['url'].split('/', 3)[-1]}", "API", ev)
        edge(host, key, "hosts", ev)
        edge(key, {"api": apps[APP], "portal": apps[PORTAL], "uat": apps["Payments UAT"]}[host],
             "serves", ev, inferred=assets[host]["status"] != "Confirmed")
    for vendor in Repo.list(db, "vendor"):
        key, ev = vendor["id"], vendor["evidence_id"]
        node(key, vendor["name"], "Vendor", ev)
        for consumer in vendor["consumers"]:
            edge(apps[consumer], key, "depends on", ev)
    for pkg in Repo.list(db, "package"):
        key, ev = pkg["purl"], pkg["evidence_id"]
        node(key, key.split("/")[-1], "Package", ev)
        edge("sbom", key, "lists", ev)
        if key in CATALOG:
            cve, _, _, _, vex, _ = CATALOG[key]
            node(cve, cve, "Advisory", ev)
            edge(key, cve, "affected" if vex == "affected" else "VEX: not affected", ev)
            if vex == "affected":
                edge(key, apps[APP], "potential impact", "EV-PACKAGE-IMPACT", inferred=True)
    return dict(nodes=list(nodes.values()), edges=edges)


def service_paths(db, key):
    data = graph(db)
    queue, visited = deque([(key, [])]), {}
    while queue:
        current, path = queue.popleft()
        if current in visited:
            continue
        visited[current] = path
        for edge in data["edges"]:
            if edge["relation"] == "depends on" and edge["target"] == current:
                queue.append((edge["source"], path + [edge]))
            if edge["relation"] in {"potential impact", "supports"} and edge["source"] == current:
                queue.append((edge["target"], path + [edge]))
    return {name: visited[name] for name in SERVICES if name in visited}


def copilot(db, query):
    text = query.casefold()
    evidence_ids, selected, actions, unknowns = [], [], [], []
    confidence = 0
    hosts = {item["host"] for item in Repo.list(db, "asset") if item["status"] != "Out of Scope"}
    mentioned = set(re.findall(r"\b(?:[a-z0-9-]+\.)+(?:example|com|net|org|io|in)\b", text))
    if mentioned - hosts or re.search(r"\b(credential|password|secret|token|exploit|payload)s?\b", text):
        answer = "The approved demo records do not establish the requested fact."
        unknowns = ["The requested fact or domain is outside the available evidence."]
    elif "quickkyc" in text or ("log4j" in text and any(word in text for word in ("depend", "impact", "services"))):
        log4j = next(iter(CATALOG))
        subjects = [("QuickKYC Demo", "kyc")] if "quickkyc" in text else []
        if "log4j" in text:
            subjects.append(("log4j-core", log4j))
            selected = [f for f in findings(db) if f.get("package") == log4j]
        lines = []
        for name, key in subjects:
            paths = service_paths(db, key)
            lines.append(f"{name} reaches {', '.join(paths)}." if paths else f"No service path is recorded for {name}.")
            evidence_ids.extend(edge["evidence_id"] for path in paths.values() for edge in path)
        answer = " ".join(lines)
        confidence = 92
        unknowns = ["Actual customer disruption is unverified."]
    elif "uat-payments" in text or "candidate" in text:
        asset = Repo.get(db, "asset", "uat")
        evidence_ids.append(asset["evidence_id"])
        answer = f"{asset['host']} is {asset['status']}. The certificate matched the approved suffix. The initial inventory lacked a matching ownership record."
        actions = ["Review the attribution evidence and record the ownership decision."]
        confidence = asset["confidence"]
    elif "changed" in text or "last 24" in text:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        records = [r for r in Repo.list(db, "change") if datetime.fromisoformat(r["timestamp"]) >= cutoff]
        answer = " ".join(f"{r['title']}. {r['detail']}" for r in records) or "No change is recorded in the last 24 hours."
        evidence_ids.extend(r["evidence_id"] for r in records)
        confidence = 95
        if not records:
            unknowns = ["The 24-hour window contains no change records."]
    elif any(word in text for word in ("fix first", "score", "priorit")):
        selected = [item for item in findings(db) if not item["exception"] and item["verdict"] in {"Confirmed", "Potential"}][:1]
        if selected:
            item = selected[0]
            detail = ", ".join(f"{f['name']} {f['points']:.2f} points" if f["points"] is not None
                               else f"{f['name']} unavailable" for f in item["factors"])
            answer = f"{item['title']} ranks first at {item['score']}/100. {detail}."
            actions = [item["action"]]
            confidence = item["confidence"]
        else:
            answer = "No finding is eligible for prioritization."
            unknowns = ["The active risk queue is empty."]
    else:
        answer = "I could not answer that from the demo evidence."
        unknowns = ["Available topics include priorities, QuickKYC, the UAT candidate, and recent changes."]
    evidence_ids.extend(ev for item in selected for ev in item["evidence_ids"])
    citations = [record for key in dict.fromkeys(evidence_ids) if (record := Repo.get(db, "evidence", key))]
    return dict(answer=answer, finding_ids=[f["id"] for f in selected], evidence_citations=citations,
                affected_assets=list(dict.fromkeys(f["asset"] for f in selected)), confidence=confidence if citations else 0,
                recommended_actions=actions, unknowns=unknowns, abstained=not citations)

