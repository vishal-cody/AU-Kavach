import re


def attribute(host, approved_domain, inventory_match, nomination_confidence):
    """Classify the synthetic certificate and inventory records."""
    in_scope = host == approved_domain or host.endswith("." + approved_domain)
    if not in_scope:
        return "Out of Scope", nomination_confidence
    if inventory_match:
        return "Confirmed", nomination_confidence
    return "Candidate", nomination_confidence


def classify_environment(host, inventory_environment=None):
    if inventory_environment:
        return inventory_environment
    labels = re.split(r"[.-]", host.split(".", 1)[0])
    for label, environment in (
        ("uat", "UAT"), ("qa", "QA"), ("dev", "Development"),
        ("test", "Testing"), ("sandbox", "Sandbox"), ("prod", "Production"),
    ):
        if label in labels:
            return environment
    return "Unknown"

