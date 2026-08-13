from typing import List
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.domain import Asset, Vulnerability, Relationship, User
from app.schemas.domain import RiskPrioritizationItem, RiskSummaryResponse
from app.graph_engine.attack_graph import AttackGraphEngine
from app.risk_engine.threatpath_model import ThreatPathRiskModel
from app.auth.security import get_current_user

router = APIRouter(prefix="/risk", tags=["Risk Engine"])

@router.get("/prioritization", response_model=List[RiskPrioritizationItem])
def get_risk_prioritization(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """
    Ranks vulnerabilities by business risk reduction impact rather than plain CVSS score.
    Answers: 'What should the security team fix FIRST, and WHY?'
    """
    assets = db.query(Asset).all()
    vulns = db.query(Vulnerability).filter(Vulnerability.status == "Open").all()
    relationships = db.query(Relationship).all()

    assets_map = {a.id: a for a in assets}
    
    engine = AttackGraphEngine()
    engine.build_graph(assets, vulns, relationships)
    paths_raw = engine.enumerate_all_attack_paths(max_paths=25)

    vulnerability_path_counts = {}
    vulnerability_targets = {}

    for p in paths_raw:
        target_asset = assets_map.get(p["target_asset_id"])
        target_name = target_asset.hostname if target_asset else "Unknown"

        for nid in p["node_ids"]:
            node_vulns = [v for v in vulns if v.asset_id == nid]
            for v in node_vulns:
                vulnerability_path_counts[v.id] = vulnerability_path_counts.get(v.id, 0) + 1
                if v.id not in vulnerability_targets:
                    vulnerability_targets[v.id] = set()
                vulnerability_targets[v.id].add(target_name)

    prioritized_list = []

    for v in vulns:
        asset = assets_map.get(v.asset_id)
        if not asset:
            continue

        base_v_risk = ThreatPathRiskModel.calculate_vulnerability_risk(
            v.cvss_score, v.severity, v.exploitability, asset.criticality, asset.exposure
        )

        affected_paths_count = vulnerability_path_counts.get(v.id, 0)
        reachable_targets = list(vulnerability_targets.get(v.id, set()))

        # Bonus weight for vulnerabilities that create paths to critical assets
        path_multiplier = 1.0 + (affected_paths_count * 0.15)
        threatpath_risk_score = round(min(100.0, base_v_risk * path_multiplier), 1)

        estimated_risk_reduction = round(threatpath_risk_score * 0.75, 1)

        why_high_risk = []
        if asset.exposure == "Internet-Facing":
            why_high_risk.append(f"Asset '{asset.hostname}' is Internet-Facing.")
        if v.cvss_score >= 8.0:
            why_high_risk.append(f"Critical CVSS score ({v.cvss_score}).")
        if affected_paths_count > 0:
            why_high_risk.append(f"Creates or contributes to {affected_paths_count} attack path(s).")
        if reachable_targets:
            why_high_risk.append(f"Can lead to critical targets: {', '.join(reachable_targets[:2])}.")

        if not why_high_risk:
            why_high_risk.append("Standard vulnerability remediation recommended.")

        prioritized_list.append({
            "vulnerability_id": v.id,
            "cve": v.cve,
            "title": v.title,
            "severity": v.severity,
            "cvss_score": v.cvss_score,
            "asset_id": asset.id,
            "asset_hostname": asset.hostname,
            "asset_criticality": asset.criticality,
            "threatpath_risk_score": threatpath_risk_score,
            "affected_attack_paths_count": affected_paths_count,
            "critical_targets_reachable": reachable_targets,
            "remediation": v.remediation,
            "estimated_risk_reduction": estimated_risk_reduction,
            "why_high_risk": why_high_risk
        })

    # Sort descending by ThreatPath Risk Score
    prioritized_list.sort(key=lambda x: x["threatpath_risk_score"], reverse=True)

    # Assign priority rank numbers
    for idx, item in enumerate(prioritized_list):
        item["priority"] = idx + 1

    return prioritized_list[:15]

@router.get("/summary", response_model=RiskSummaryResponse)
def get_risk_summary(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    prioritized = get_risk_prioritization(db=db, current_user=current_user)
    
    if prioritized:
        overall_risk = round(sum([p["threatpath_risk_score"] for p in prioritized[:5]]) / min(5, len(prioritized)), 1)
    else:
        overall_risk = 15.0

    if overall_risk >= 81.0:
        risk_level = "Critical"
    elif overall_risk >= 61.0:
        risk_level = "High"
    elif overall_risk >= 31.0:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    crit_paths_count = sum([p["affected_attack_paths_count"] for p in prioritized])
    high_vulns_count = len([p for p in prioritized if p["cvss_score"] >= 7.0])
    crit_assets_count = db.query(Asset).filter(Asset.is_critical_target == True).count()

    return RiskSummaryResponse(
        overall_environment_risk=overall_risk,
        risk_level=risk_level,
        critical_attack_paths_count=crit_paths_count,
        high_risk_vulnerabilities_count=high_vulns_count,
        critical_assets_count=crit_assets_count,
        top_remediation_actions=prioritized[:5]
    )
