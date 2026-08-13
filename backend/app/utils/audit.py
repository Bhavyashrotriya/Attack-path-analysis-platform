import datetime
from sqlalchemy.orm import Session
from app.models.domain import AuditLog, User

def log_security_event(
    db: Session,
    user: User,
    action: str,
    target_type: str,
    target_id: str,
    details: str,
    risk_delta: float = None
):
    """
    Creates an audit log entry for security and administrative actions.
    """
    audit = AuditLog(
        timestamp=datetime.datetime.utcnow(),
        user_id=user.id if user else None,
        username=user.username if user else "System",
        user_role=user.role if user else "System",
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id else None,
        details=details,
        risk_delta=risk_delta
    )
    db.add(audit)
    db.commit()
    db.refresh(audit)
    return audit
