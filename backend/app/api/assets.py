from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.domain import Asset, User
from app.schemas.domain import AssetCreate, AssetUpdate, AssetResponse
from app.auth.security import get_current_user, require_role
from app.utils.audit import log_security_event

router = APIRouter(prefix="/assets", tags=["Assets"])

@router.get("", response_model=List[AssetResponse])
def list_assets(
    environment: Optional[str] = None,
    criticality: Optional[str] = None,
    exposure: Optional[str] = None,
    asset_type: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    query = db.query(Asset)
    if environment:
        query = query.filter(Asset.environment == environment)
    if criticality:
        query = query.filter(Asset.criticality == criticality)
    if exposure:
        query = query.filter(Asset.exposure == exposure)
    if asset_type:
        query = query.filter(Asset.asset_type == asset_type)
    if search:
        s_term = f"%{search}%"
        query = query.filter(
            (Asset.hostname.ilike(s_term)) | (Asset.name.ilike(s_term)) | (Asset.ip_address.ilike(s_term))
        )
    return query.order_by(Asset.id.asc()).all()

@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(asset_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=44, detail="Asset not found.")
    return asset

@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
def create_asset(
    asset_in: AssetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Admin", "Security Analyst"]))
):
    existing = db.query(Asset).filter(Asset.hostname == asset_in.hostname).first()
    if existing:
        raise HTTPException(status_code=400, detail=f"Asset with hostname '{asset_in.hostname}' already exists.")

    asset = Asset(**asset_in.dict())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    log_security_event(db, current_user, "Create", "Asset", str(asset.id), f"Created asset {asset.hostname}")
    return asset

@router.put("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: int,
    asset_in: AssetUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Admin", "Security Analyst"]))
):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")

    update_data = asset_in.dict(exclude_unset=True)
    for field, val in update_data.items():
        setattr(asset, field, val)

    db.commit()
    db.refresh(asset)
    log_security_event(db, current_user, "Update", "Asset", str(asset.id), f"Updated asset {asset.hostname}")
    return asset

@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Admin"]))
):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")

    hostname = asset.hostname
    db.delete(asset)
    db.commit()
    log_security_event(db, current_user, "Delete", "Asset", str(asset_id), f"Deleted asset {hostname}")
    return None
