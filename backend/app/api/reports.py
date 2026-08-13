from fastapi import APIRouter, Depends, Response, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.domain import Asset, Vulnerability, Relationship, User
from app.schemas.domain import ReportGenerationRequest
from app.reports.pdf_generator import ThreatPathReportGenerator
from app.api.dashboard import get_dashboard_metrics
from app.api.attack_paths import list_attack_paths
from app.api.risk import get_risk_prioritization
from app.auth.security import get_current_user
from app.utils.audit import log_security_event

router = APIRouter(prefix="/reports", tags=["Reports"])

@router.post("/generate")
def generate_report(
    req: ReportGenerationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    metrics = get_dashboard_metrics(db=db, current_user=current_user)
    paths = list_attack_paths(db=db, current_user=current_user)
    remediations = get_risk_prioritization(db=db, current_user=current_user)

    top_paths_dicts = [
        {
            "path_id": p.path_id,
            "entry_point_hostname": p.entry_point_hostname,
            "target_hostname": p.target_hostname,
            "path_length": p.path_length,
            "risk_score": p.risk_score,
            "severity": p.severity
        } for p in paths[:6]
    ]

    report_data = {
        "title": req.title,
        "overall_risk": metrics.overall_risk_score,
        "risk_level": "Critical" if metrics.overall_risk_score >= 80 else ("High" if metrics.overall_risk_score >= 60 else "Medium"),
        "total_assets": metrics.total_assets,
        "critical_assets": metrics.critical_assets,
        "open_vulnerabilities": metrics.open_vulnerabilities,
        "critical_vulns": metrics.critical_vulnerabilities,
        "attack_paths_count": metrics.total_attack_paths,
        "high_risk_paths_count": metrics.high_risk_paths,
        "top_attack_paths": top_paths_dicts,
        "top_remediations": remediations[:5]
    }

    log_security_event(db, current_user, "GenerateReport", "Report", req.format, f"Generated security report ({req.format.upper()})")

    if req.format.lower() == "pdf":
        pdf_bytes = ThreatPathReportGenerator.generate_pdf_report(report_data)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=threatpath_security_report.pdf"}
        )
    else:
        return report_data
