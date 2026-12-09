"""Features 4, 8 & 9: Scam Network Detection, Duplicate Scam Similarity, and Fraud Pattern Intelligence."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import FraudPattern, FraudReport, JobListing, Recruiter, RiskLabel, SuspiciousContact
from app.schemas.jobs import RiskIndicator


def _tokenize(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]{3,}", text.lower()) if t not in {"the", "and", "for", "with", "this", "that"}}


def find_similar_scam_postings(
    db: Session,
    title: str,
    description: str,
    threshold: float = 0.58,
) -> tuple[bool, list[dict[str, Any]]]:
    """Detect exact or slightly modified duplicate fraudulent job advertisements using Jaccard similarity."""
    query_tokens = _tokenize(f"{title} {description}")
    if not query_tokens:
        return False, []

    flagged_jobs = (
        db.query(JobListing)
        .filter(JobListing.risk_label.in_([RiskLabel.FRAUDULENT, RiskLabel.SUSPICIOUS]))
        .order_by(JobListing.id.desc())
        .limit(200)
        .all()
    )

    matches: list[dict[str, Any]] = []
    for job in flagged_jobs:
        candidate_tokens = _tokenize(f"{job.title} {job.description}")
        if not candidate_tokens:
            continue
        intersection = len(query_tokens & candidate_tokens)
        union = len(query_tokens | candidate_tokens)
        similarity = intersection / union if union else 0.0
        if similarity >= threshold:
            matches.append(
                {
                    "job_id": job.id,
                    "title": job.title,
                    "company_name": job.company_name,
                    "similarity": round(similarity, 3),
                    "risk_label": job.risk_label.value,
                }
            )

    matches.sort(key=lambda m: m["similarity"], reverse=True)
    return len(matches) > 0, matches[:5]


def compute_network_risk(
    db: Session,
    *,
    company_name: str,
    contact_email: str | None,
    contact_phone: str | None,
) -> tuple[float, list[RiskIndicator]]:
    """Score cross-entity scam network linkages (shared emails, phones, company names)."""
    indicators: list[RiskIndicator] = []
    score = 0.0

    if contact_email:
        norm_email = contact_email.lower().strip()
        sc = (
            db.query(SuspiciousContact)
            .filter(SuspiciousContact.contact_type == "email", SuspiciousContact.contact_value == norm_email)
            .first()
        )
        if sc:
            score += min(0.5, 0.2 + sc.report_count * 0.08)
            indicators.append(
                RiskIndicator(
                    code="SCAM_NETWORK_EMAIL_LINK",
                    category="scam_network",
                    severity="high",
                    weight=0.35,
                    explanation=f"Email '{norm_email}' is linked to {sc.report_count} prior suspicious record(s).",
                    evidence=norm_email,
                )
            )

    if contact_phone:
        norm_phone = contact_phone.strip()
        sc_phone = (
            db.query(SuspiciousContact)
            .filter(SuspiciousContact.contact_type == "phone", SuspiciousContact.contact_value == norm_phone)
            .first()
        )
        if sc_phone:
            score += min(0.45, 0.2 + sc_phone.report_count * 0.08)
            indicators.append(
                RiskIndicator(
                    code="SCAM_NETWORK_PHONE_LINK",
                    category="scam_network",
                    severity="high",
                    weight=0.30,
                    explanation=f"Phone '{norm_phone}' is linked to {sc_phone.report_count} prior fraud record(s).",
                    evidence=norm_phone,
                )
            )

    if company_name:
        prior_fraud_jobs = (
            db.query(JobListing)
            .filter(
                JobListing.company_name.ilike(f"%{company_name.strip()}%"),
                JobListing.risk_label == RiskLabel.FRAUDULENT,
            )
            .count()
        )
        if prior_fraud_jobs > 0:
            score += min(0.4, prior_fraud_jobs * 0.15)
            indicators.append(
                RiskIndicator(
                    code="COMPANY_LINKED_TO_PRIOR_SCAMS",
                    category="scam_network",
                    severity="medium",
                    weight=0.20,
                    explanation=f"{prior_fraud_jobs} previously flagged fraudulent job(s) reference '{company_name}'.",
                )
            )

    return round(min(1.0, score), 3), indicators


def build_scam_network_graph(db: Session, limit: int = 80) -> dict[str, Any]:
    """Construct an adjacency node/edge graph linking suspicious recruiters, emails, phones, and companies."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def _add_node(node_id: str, label: str, node_type: str, risk: float = 50.0) -> None:
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, "label": label, "type": node_type, "risk": risk}

    reports = db.query(FraudReport).order_by(FraudReport.id.desc()).limit(limit).all()
    for rep in reports:
        comp = rep.company_name or rep.target_name
        comp_id = f"company:{comp.lower()}"
        _add_node(comp_id, comp, "company", 75.0)
        if rep.contact_email:
            em_id = f"email:{rep.contact_email.lower()}"
            _add_node(em_id, rep.contact_email.lower(), "email", 85.0)
            edges.append({"source": em_id, "target": comp_id, "relation": "reported_contact"})
        if rep.contact_phone:
            ph_id = f"phone:{rep.contact_phone}"
            _add_node(ph_id, rep.contact_phone, "phone", 80.0)
            edges.append({"source": ph_id, "target": comp_id, "relation": "reported_phone"})

    recruiters = (
        db.query(Recruiter)
        .filter(Recruiter.risk_label != RiskLabel.GENUINE)
        .order_by(Recruiter.id.desc())
        .limit(limit)
        .all()
    )
    for rec in recruiters:
        rec_id = f"recruiter:{rec.id}"
        _add_node(rec_id, rec.full_name, "recruiter", rec.risk_score)
        if rec.claimed_company_name:
            comp_id = f"company:{rec.claimed_company_name.lower()}"
            _add_node(comp_id, rec.claimed_company_name, "company", rec.risk_score)
            edges.append({"source": rec_id, "target": comp_id, "relation": "claims_affiliation"})
        if rec.email:
            em_id = f"email:{rec.email.lower()}"
            _add_node(em_id, rec.email.lower(), "email", rec.risk_score)
            edges.append({"source": rec_id, "target": em_id, "relation": "uses_email"})

    # Cluster counts
    degree_map: dict[str, int] = defaultdict(int)
    for e in edges:
        degree_map[e["source"]] += 1
        degree_map[e["target"]] += 1
    hubs = sorted(
        [{"node": nodes[k]["label"], "type": nodes[k]["type"], "connections": v} for k, v in degree_map.items()],
        key=lambda x: x["connections"],
        reverse=True,
    )[:10]

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "top_connected_hubs": hubs,
        },
    }


def record_fraud_patterns(db: Session, indicators: list[RiskIndicator]) -> None:
    """Aggregate observed indicators into FraudPattern intelligence records."""
    pending: dict[str, FraudPattern] = {}
    for ind in indicators:
        existing = pending.get(ind.code)
        if existing is None:
            existing = db.query(FraudPattern).filter(FraudPattern.pattern_key == ind.code).first()
        if existing is None:
            existing = FraudPattern(
                pattern_key=ind.code,
                title=ind.code.replace("_", " ").title(),
                category=ind.category,
                occurrence_count=1,
                severity_weight=ind.weight,
                sample_indicators=[ind.evidence or ind.explanation],
            )
            db.add(existing)
            pending[ind.code] = existing
        else:
            existing.occurrence_count += 1
            if ind.evidence and ind.evidence not in existing.sample_indicators and len(existing.sample_indicators) < 5:
                existing.sample_indicators = [*existing.sample_indicators, ind.evidence]
            pending[ind.code] = existing
