from datetime import datetime, timedelta, timezone

from discovery_service import attribute, classify_environment
from repository import Repository as Repo

APP = "Mobile Banking API"
PORTAL = "Customer Portal"
VENDORS = [
    dict(id="kyc", name="QuickKYC Demo", role="Identity verification", consumers=[APP, PORTAL]),
    dict(id="pay", name="PaySwitch Gateway Demo", role="Payment processing", consumers=[APP, "Payments UAT"]),
    dict(id="cdn", name="CloudEdge CDN Demo", role="Traffic protection", consumers=[APP]),
]
APIS = [
    ("mobile", "api", "/v2/mobile", "REST", "v2.4", "OAuth2 + mTLS", "OpenAPI 3.1"),
    ("soap", "api", "/v1/soap/onboarding", "SOAP", "v1.0", "Static API Key", "Undocumented"),
    ("graphql", "portal", "/graphql", "GraphQL", "v1.2", "JWT", "Introspection exposed"),
    ("payouts", "uat", "/api/v1/payouts", "REST", "v1.0-rc", "None", "Undocumented"),
]
ASSETS = [
    ("api", "api.demo-bank.example", "Confirmed", "Production", "Tier-1 Critical", "Cloudflare WAF", "TLS 1.3", ["Nginx 1.24", "Spring Boot 2.6.1", "OpenJDK 17"], 96),
    ("uat", "uat-payments.demo-bank.example", "Candidate", "UAT", "High", "None (Direct Exposure)", "Self-signed / TLS 1.2", ["Apache 2.4.49", "PostgreSQL 13"], 82),
    ("portal", "portal.demo-bank.example", "Confirmed", "Production", "Tier-1 Critical", "CloudEdge CDN", "TLS 1.3", ["React 18", "Node.js 20"], 98),
    ("legacy", "legacy-admin.demo-bank.example", "Confirmed", "QA", "Medium", "None (Direct Exposure)", "TLS 1.2", ["IIS 10", "ASP.NET"], 92),
    ("lookalike", "demo-bank-offers-promo.example", "Out of Scope", "Unknown", "Unknown", "Unknown", "Unknown", [], 22),
]
CATALOG = {
    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1": ("CVE-2021-44228", 8.5, .72, True, "affected", "CIVN-2021-0345"),
    "pkg:npm/lodash@4.17.19": ("CVE-2021-23337", 7.2, .14, False, "not_affected", None),
}
PACKAGES = list(CATALOG) + ["pkg:pypi/requests@2.31.0"]
SERVICES = ["Customer onboarding", "Mobile banking", "Digital payments"]
REASONS = {
    "api": "Approved domain suffix plus a matching inventory entry.",
    "uat": "Synthetic certificate record matches the approved domain suffix. No CMDB ownership record exists.",
    "portal": "Approved domain suffix plus a matching inventory entry.",
    "legacy": "Approved domain suffix plus a matching inventory entry.",
    "lookalike": "Name resemblance only. The host is outside the approved suffix and has no ownership record.",
}


def seed(db):
    if Repo.get(db, "settings", "demo"):
        return
    current = datetime.now(timezone.utc)

    def stamp(hours):
        return (current - timedelta(hours=hours)).isoformat(timespec="seconds")

    def evidence(key, source, summary, hours=2):
        Repo.put(db, "evidence", dict(id=key, source=source, summary=summary, timestamp=stamp(hours)))

    Repo.put(db, "settings", dict(id="demo", passive_only=True, active_probes_sent=0))
    for seed_value in ["demo-bank.example", "198.51.100.0/24", "AS64512", "cloud-acct-demo-prod-01",
                       "github.com/demo-bank/mobile-api-repo", *(vendor["name"] for vendor in VENDORS)]:
        Repo.put(db, "scope", dict(id=seed_value, value=seed_value))
    for key, host, status, env, criticality, waf, tls, tech, confidence in ASSETS:
        inventory_match = status == "Confirmed"
        status, confidence = attribute(host, "demo-bank.example", inventory_match, confidence)
        env = classify_environment(host, env if inventory_match else None)
        source = "Synthetic certificate transparency export" if key in {"uat", "lookalike"} else "Synthetic CMDB and DNS export"
        ev = f"EV-ASSET-{key.upper()}"
        evidence(ev, source, REASONS[key])
        Repo.put(db, "asset", dict(id=key, host=host, status=status, environment=env, criticality=criticality,
                                  waf=waf, tls=tls, tech=tech, confidence=confidence, source=source,
                                  evidence_id=ev, first_seen=stamp(6 if key == "uat" else 48), last_seen=stamp(2),
                                  dns_provider="DemoDNS" if tech else "Unknown", passive_ports=[443] if tech else [],
                                  ip="198.51.100.42" if tech else None, asn="AS64512" if tech else None,
                                  owner=None if key in {"uat", "lookalike"} else "Digital Banking Engineering"))
    hosts = {asset[0]: asset[1] for asset in ASSETS}
    for key, asset, path, protocol, version, auth, docs in APIS:
        ev = f"EV-API-{key.upper()}"
        evidence(ev, "Synthetic API inventory export", f"{protocol} {version}, {auth} authentication, {docs}.")
        Repo.put(db, "api", dict(id=key, asset_id=asset, url=f"https://{hosts[asset]}{path}", protocol=protocol,
                                version=version, auth=auth, docs=docs, exposure="Public", evidence_id=ev))
    for index, purl in enumerate(PACKAGES):
        ev = f"EV-SBOM-{index + 1}"
        advisory = CATALOG.get(purl)
        summary = f"Fictional deployment SBOM lists {purl}."
        if advisory:
            summary += f" Local advisory {advisory[0]} and deployment VEX state: {advisory[4]}."
        evidence(ev, "Synthetic SBOM and advisory snapshot", summary)
        Repo.put(db, "package", dict(id=purl, purl=purl, relationship="Transitive" if index == 1 else "Direct",
                                    evidence_id=ev))
    for vendor in VENDORS:
        ev = f"EV-VENDOR-{vendor['id'].upper()}"
        evidence(ev, "Synthetic vendor and service registry", f"{vendor['name']} supports {', '.join(vendor['consumers'])}.")
        Repo.put(db, "vendor", dict(vendor, evidence_id=ev))
    evidence("EV-SERVICE-MAP", "Synthetic service ownership registry",
             "Mobile Banking API supports mobile banking and digital payments. Customer Portal and Mobile Banking API support onboarding.")
    evidence("EV-PACKAGE-IMPACT", "Synthetic dependency inference",
             "The deployment inventory links the component to the Mobile Banking API. Customer impact is conditional on the affected code path.")
    for number, hours, title, detail, ev in [
        (1, 16, "New UAT certificate", REASONS["uat"], "EV-ASSET-UAT"),
        (2, 12, "Undocumented SOAP endpoint", "A supplied API inventory includes a legacy onboarding endpoint.", "EV-API-SOAP"),
        (3, 7, "New SBOM dependency", "A deployment SBOM adds log4j-core 2.14.1.", "EV-SBOM-1"),
        (4, 2, "KEV signal escalated", "The synthetic advisory snapshot adds a KEV flag to the log4j finding.", "EV-SBOM-1"),
    ]:
        Repo.put(db, "change", dict(id=f"delta-{number}", timestamp=stamp(hours), title=title, detail=detail, evidence_id=ev))
    Repo.audit(db, "Demo initialized", "Loaded synthetic bank, vendor, certificate and software inventory fixtures.")

