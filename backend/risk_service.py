WEIGHTS = {
    "CVSS": 0.25,
    "Exploit signal": 0.25,
    "External exposure": 0.20,
    "Business criticality": 0.15,
    "Dependency blast radius": 0.10,
    "Change recency": 0.05,
}


def score(values, evidence_confidence):
    available = sum(weight for name, weight in WEIGHTS.items() if values.get(name) is not None)
    factors = []
    for name, weight in WEIGHTS.items():
        value = values.get(name)
        effective_weight = weight / available if value is not None else 0
        factors.append(dict(name=name, value=value, weight=effective_weight,
                            points=round(100 * value * effective_weight, 4) if value is not None else None))
    result = round(100 * sum(factor["value"] * factor["weight"] for factor in factors
                             if factor["value"] is not None)) if available else None
    severity = next((label for cutoff, label in [(85, "Critical"), (65, "High"), (35, "Medium"), (0, "Low")]
                     if result is not None and result >= cutoff), "Unrated")
    return dict(score=result, severity=severity, confidence=round(evidence_confidence * available), factors=factors)

