from typing import List
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.domain import MitreTechnique, User
from app.schemas.domain import MitreTechniqueResponse
from app.auth.security import get_current_user

router = APIRouter(prefix="/mitre", tags=["MITRE ATT&CK"])

@router.get("")
@router.get("/techniques", response_model=List[MitreTechniqueResponse])
def list_mitre_techniques(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    return db.query(MitreTechnique).all()

@router.get("/matrix")
def get_mitre_matrix(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """
    Returns techniques grouped by MITRE ATT&CK Tactics.
    """
    techniques = db.query(MitreTechnique).all()
    matrix = {}
    
    for t in techniques:
        if t.tactic not in matrix:
            matrix[t.tactic] = []
        matrix[t.tactic].append({
            "id": t.id,
            "technique_id": t.technique_id,
            "name": t.name,
            "description": t.description
        })

    return matrix
