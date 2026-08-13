from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.domain import Relationship, Asset, User
from app.schemas.domain import RelationshipCreate, RelationshipResponse
from app.auth.security import get_current_user, require_role
from app.utils.audit import log_security_event

router = APIRouter(prefix="/relationships", tags=["Relationships"])

@router.get("", response_model=List[RelationshipResponse])
def list_relationships(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    results = db.query(Relationship).all()
    assets_map = {a.id: a.hostname for a in db.query(Asset).all()}
    
    output = []
    for r in results:
        resp = RelationshipResponse.from_orm(r)
        resp.source_hostname = assets_map.get(r.source_asset_id, f"Asset-{r.source_asset_id}")
        resp.destination_hostname = assets_map.get(r.destination_asset_id, f"Asset-{r.destination_asset_id}")
        output.append(resp)
    return output

@router.post("", response_model=RelationshipResponse, status_code=status.HTTP_201_CREATED)
def create_relationship(
    rel_in: RelationshipCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Admin", "Security Analyst"]))
):
    source = db.query(Asset).filter(Asset.id == rel_in.source_asset_id).first()
    dest = db.query(Asset).filter(Asset.id == rel_in.destination_asset_id).first()
    if not source or not dest:
        raise HTTPException(status_code=400, detail="Source or Destination asset does not exist.")

    rel = Relationship(**rel_in.dict())
    db.add(rel)
    db.commit()
    db.refresh(rel)

    log_security_event(db, current_user, "Create", "Relationship", str(rel.id), f"Created {rel.relationship_type} between {source.hostname} and {dest.hostname}")
    resp = RelationshipResponse.from_orm(rel)
    resp.source_hostname = source.hostname
    resp.destination_hostname = dest.hostname
    return resp

@router.delete("/{rel_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_relationship(
    rel_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Admin"]))
):
    rel = db.query(Relationship).filter(Relationship.id == rel_id).first()
    if not rel:
        raise HTTPException(status_code=404, detail="Relationship not found.")

    db.delete(rel)
    db.commit()
    log_security_event(db, current_user, "Delete", "Relationship", str(rel_id), f"Deleted relationship #{rel_id}")
    return None
