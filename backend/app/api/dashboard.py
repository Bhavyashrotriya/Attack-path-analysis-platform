from typing import Dict, Any
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.domain import Asset, Vulnerability, Relationship, AuditLog, User
from app.schemas.domain import DashboardMetricsResponse
from app.api.attack_paths import list_attack_paths
from app.api.risk import get_risk_prioritization
from app.auth.security import get_current_user

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])

@router.get("", response_model=DashboardMetricsResponse)
@router.get("/stats", response_model=DashboardMetricsResponse)
@router.get("/metrics", response_model=DashboardMetricsResponse)
def get_dashboard_metrics(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    total_assets = db.query(Asset).count()
    open_vulns = db.query(Vulnerability).filter(Vulnerability.status == "Open").all()
    crit_vulns = [v for v in open_vulns if v.cvss_score >= 8.0 or v.severity == "Critical"]
    crit_assets = db.query(Asset).filter(Asset.is_critical_target == True).count()

    paths = list_attack_paths(db=db, current_user=current_user)
    high_risk_paths = [p for p in paths if p.risk_score >= 60.0]

    # Vulnerabilities by severity
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for v in open_vulns:
        if v.severity in sev_counts:
            sev_counts[v.severity] += 1
        else:
            sev_counts["Medium"] += 1

    # Assets by criticality
    crit_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    all_assets = db.query(Asset).all()
    for a in all_assets:
        if a.criticality in crit_counts:
            crit_counts[a.criticality] += 1
        else:
            crit_counts["Medium"] += 1

    # Overall environment risk calculation
    if paths:
        overall_risk = round(sum([p.risk_score for p in paths[:5]]) / min(5, len(paths)), 1)
    else:
        overall_risk = 15.0

    # Top risky assets
    asset_vuln_counts = {}
    for v in open_vulns:
        asset_vuln_counts[v.asset_id] = asset_vuln_counts.get(v.asset_id, 0) + 1

    top_assets = []
    for a in all_assets[:5]:
        v_count = asset_vuln_counts.get(a.id, 0)
        risk = round(min(100.0, (v_count * 15.0) + (80.0 if a.is_critical_target else 20.0)), 1)
        top_assets.append({
            "id": a.id,
            "hostname": a.hostname,
            "name": a.name,
            "asset_type": a.asset_type,
            "criticality": a.criticality,
            "exposure": a.exposure,
            "vulnerability_count": v_count,
            "risk_score": risk
        })
    top_assets.sort(key=lambda x: x["risk_score"], reverse=True)

    # Top recommendations
    priorities = get_risk_prioritization(db=db, current_user=current_user)
    top_recs = [
        {
            "priority": p["priority"],
            "cve": p["cve"],
            "asset_hostname": p["asset_hostname"],
            "threatpath_risk_score": p["threatpath_risk_score"],
            "estimated_risk_reduction": p["estimated_risk_reduction"],
            "action": f"Patch {p['cve']} on {p['asset_hostname']} to eliminate {p['affected_attack_paths_count']} attack path(s)."
        } for p in priorities[:4]
    ]

    # Recent security audit trail incidents
    audit_logs = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(6).all()
    incidents = [
        {
            "id": log.id,
            "timestamp": log.timestamp.strftime("%Y-%m-%d %H:%M"),
            "username": log.username,
            "action": log.action,
            "details": log.details
        } for log in audit_logs
    ]

    return DashboardMetricsResponse(
        total_assets=total_assets,
        open_vulnerabilities=len(open_vulns),
        critical_vulnerabilities=len(crit_vulns),
        critical_assets=crit_assets,
        total_attack_paths=len(paths),
        high_risk_paths=len(high_risk_paths),
        overall_risk_score=overall_risk,
        vulnerabilities_by_severity=sev_counts,
        assets_by_criticality=crit_counts,
        top_risky_assets=top_assets,
        top_recommendations=top_recs,
        recent_incidents=incidents
    )
