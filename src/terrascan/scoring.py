"""Explainable triage heuristic. It is not a calibrated probability of compromise."""
from math import isfinite


def calculate_risk(kev: bool, epss: float | None, criticality: int,
                   confidence: float = 1.0, relationship_exposure: float = 0.0) -> dict:
    """Return a bounded score plus factor-level provenance and uncertainty cues.

    Weights are an explicit research baseline, not learned coefficients. Unknown EPSS
    remains unknown and is never silently interpreted as evidence of safety.
    """
    raw_epss = None if epss is None else float(epss)
    if raw_epss is not None and not isfinite(raw_epss):
        raise ValueError("EPSS must be finite")
    epss_value = None if raw_epss is None else min(max(raw_epss, 0.0), 1.0)
    criticality_value = min(max(int(criticality), 1), 5)
    confidence_value = min(max(float(confidence), 0.0), 1.0)
    relationship_value = min(max(float(relationship_exposure), 0.0), 1.0)

    kev_points = 45.0 if kev else 0.0
    epss_points = (epss_value or 0.0) * 30.0
    criticality_points = (criticality_value / 5) * 15.0
    relationship_points = relationship_value * 5.0
    confidence_points = confidence_value * 5.0
    score = round(min(kev_points + epss_points + criticality_points + relationship_points + confidence_points, 100), 1)
    band = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"

    reasons = []
    if kev:
        reasons.append("CISA KEV: this CVE is listed as exploited in the wild")
    if epss_value is None:
        reasons.append("EPSS unavailable: exploitation probability is unknown")
    elif epss_value >= 0.5:
        reasons.append(f"Elevated EPSS estimate: {epss_value:.1%}")
    if criticality_value >= 4:
        reasons.append(f"High business criticality: {criticality_value}/5")
    if relationship_value > 0:
        reasons.append(f"Relationship exposure contribution: {relationship_value:.0%}")
    if confidence_value < 0.7:
        reasons.append("Evidence confidence is limited")
    if not reasons:
        reasons.append("No strong exploitation signal in the available inputs")

    missing = []
    if epss_value is None:
        missing.append("EPSS")
    if confidence_value < 0.7:
        missing.append("high-confidence asset evidence")

    known_facts = [
        f"KEV status: {'listed as exploited in the wild' if kev else 'not listed in CISA KEV'}",
        f"Business criticality: {criticality_value}/5",
        f"Evidence confidence input: {confidence_value:.0%}",
    ]
    if epss_value is not None:
        known_facts.append(f"FIRST EPSS estimate: {epss_value:.1%}")
    if relationship_value > 0:
        known_facts.append(f"Temporal relationship exposure context: {relationship_value:.0%}")

    uncertainties = [
        "Heuristic triage score; not a calibrated ML probability or proof of exploitability",
        "Does not verify whether a vulnerable code path is reachable or mitigated by controls",
    ]
    if epss_value is None:
        uncertainties.append("EPSS score unavailable for this CVE")
    if confidence_value < 0.7:
        uncertainties.append("Underlying asset/applicability evidence confidence is below 0.70")

    verification = [
        "Verify installed version, vendor backports, and runtime configuration against the authoritative advisory",
    ]
    if relationship_value > 0:
        verification.append("Review connected high-criticality TerraGraph paths and network exposure controls")
    if epss_value is None:
        verification.append("Re-check FIRST EPSS and CISA KEV after next intelligence synchronisation")
    if confidence_value < 0.7:
        verification.append("Collect stronger provenance evidence before escalating remediation")

    return {
        "score": score, "band": band, "reasons": reasons,
        "factors": {"kev_points": round(kev_points, 1), "epss_points": round(epss_points, 1),
                    "criticality_points": round(criticality_points, 1),
                    "relationship_points": round(relationship_points, 1),
                    "confidence_points": round(confidence_points, 1)},
        "epss": epss_value, "kev": bool(kev), "confidence": confidence_value,
        "relationship_exposure": relationship_value,
        "data_completeness": round(1 - len(missing) / 2, 2),
        "unknown_inputs": missing,
        "known_facts": known_facts,
        "uncertainties": uncertainties,
        "recommended_verification": verification,
        "methodology": "TERRASCAN transparent heuristic v0.4; not a probability or proof of exploitability",
    }
