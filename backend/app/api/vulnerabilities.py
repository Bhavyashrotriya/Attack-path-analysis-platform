from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.domain import Vulnerability, Asset, User
from app.schemas.domain import VulnerabilityCreate, VulnerabilityUpdate, VulnerabilityResponse
from app.auth.security import get_current_user, require_role
from app.utils.audit import log_security_event

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities"])

@router.get("", response_model=List[VulnerabilityResponse])
def list_vulnerabilities(
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(None, alias="status"),
    asset_id: Optional[int] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    query = db.query(Vulnerability, Asset.hostname.label("asset_hostname")).join(
        Asset, Vulnerability.asset_id == Asset.id
    )

    if severity:
        query = query.filter(Vulnerability.severity == severity)
    if status_filter:
        query = query.filter(Vulnerability.status == status_filter)
    if asset_id:
        query = query.filter(Vulnerability.asset_id == asset_id)
    if search:
        s_term = f"%{search}%"
        query = query.filter(
            (Vulnerability.cve.ilike(s_term)) |
            (Vulnerability.title.ilike(s_term)) |
            (Vulnerability.vulnerability_id.ilike(s_term))
        )

    results = []
    for vuln, hostname in query.order_by(Vulnerability.cvss_score.desc()).all():
        resp = VulnerabilityResponse.from_orm(vuln)
        resp.asset_hostname = hostname
        results.append(resp)
    return results

@router.get("/{vuln_id}", response_model=VulnerabilityResponse)
def get_vulnerability(vuln_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    item = db.query(Vulnerability, Asset.hostname.label("asset_hostname")).join(
        Asset, Vulnerability.asset_id == Asset.id
    ).filter(Vulnerability.id == vuln_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    vuln, hostname = item
    resp = VulnerabilityResponse.from_orm(vuln)
    resp.asset_hostname = hostname
    return resp

@router.post("", response_model=VulnerabilityResponse, status_code=status.HTTP_201_CREATED)
def create_vulnerability(
    vuln_in: VulnerabilityCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Admin", "Security Analyst"]))
):
    asset = db.query(Asset).filter(Asset.id == vuln_in.asset_id).first()
    if not asset:
        raise HTTPException(status_code=400, detail="Target asset does not exist.")

    vuln = Vulnerability(**vuln_in.dict())
    db.add(vuln)
    db.commit()
    db.refresh(vuln)
    
    log_security_event(db, current_user, "Create", "Vulnerability", str(vuln.id), f"Added vulnerability {vuln.cve} to asset {asset.hostname}")
    resp = VulnerabilityResponse.from_orm(vuln)
    resp.asset_hostname = asset.hostname
    return resp

@router.put("/{vuln_id}", response_model=VulnerabilityResponse)
def update_vulnerability(
    vuln_id: int,
    vuln_in: VulnerabilityUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Admin", "Security Analyst"]))
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")

    old_status = vuln.status
    update_data = vuln_in.dict(exclude_unset=True)
    for field, val in update_data.items():
        setattr(vuln, field, val)

    db.commit()
    db.refresh(vuln)
    
    asset = db.query(Asset).filter(Asset.id == vuln.asset_id).first()
    log_security_event(db, current_user, "Update", "Vulnerability", str(vuln.id), f"Updated {vuln.cve} status from {old_status} -> {vuln.status}")
    resp = VulnerabilityResponse.from_orm(vuln)
    resp.asset_hostname = asset.hostname if asset else "Unknown"
    return resp
