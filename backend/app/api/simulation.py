from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.domain import Simulation, User
from app.schemas.domain import SimulationRequest, SimulationResponse
from app.services.simulation_service import WhatIfSimulationService
from app.auth.security import get_current_user, require_role
from app.utils.audit import log_security_event

router = APIRouter(prefix="/simulation", tags=["What-If Security Simulation"])

@router.post("/run", response_model=SimulationResponse)
def run_simulation(
    req: SimulationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Admin", "Security Analyst"]))
):
    result = WhatIfSimulationService.run_simulation(
        db=db,
        action_type=req.action_type,
        target_vulnerability_id=req.target_vulnerability_id,
        target_relationship_id=req.target_relationship_id,
        target_asset_id=req.target_asset_id
    )

    # Log simulation entry in DB
    sim_db = Simulation(
        user_id=current_user.id,
        action_type=req.action_type,
        target_vulnerability_id=req.target_vulnerability_id,
        target_relationship_id=req.target_relationship_id,
        target_asset_id=req.target_asset_id,
        initial_risk_score=result["initial_risk_score"],
        simulated_risk_score=result["simulated_risk_score"],
        risk_reduction_points=result["risk_reduction_points"],
        risk_reduction_percentage=result["risk_reduction_percentage"],
        estimated_cost=result["estimated_cost"],
        roi_score=result["roi_score"],
        summary=result["summary"]
    )
    db.add(sim_db)
    db.commit()

    log_security_event(
        db, current_user, "Simulate", "WhatIfSimulation", str(sim_db.id),
        f"Ran simulation '{req.action_type}'. Risk reduced from {result['initial_risk_score']} -> {result['simulated_risk_score']} ({result['risk_reduction_percentage']}%)",
        risk_delta=-result["risk_reduction_points"]
    )

    return result
