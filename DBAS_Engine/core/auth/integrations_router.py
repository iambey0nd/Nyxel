"""
Notification integrations API (Slack / generic webhook). See
core/auth/models.py's NotificationIntegration docstring for the data model
and core/notifications.py for the actual sending logic -- this file is just
CRUD + a "send a test message now" endpoint, mirroring domains_router.py's
structure.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .db import get_db
from .models import User, NotificationIntegration, _SEVERITY_ORDER
from .dependencies import get_current_user, require_role
from .. import notifications
from datetime import datetime, timezone

router = APIRouter()

_VALID_TYPES = ("slack", "webhook")


class CreateIntegrationRequest(BaseModel):
    type: str
    name: str
    url: str
    min_severity: str = "Info"


class UpdateIntegrationRequest(BaseModel):
    name: str | None = None
    min_severity: str | None = None
    active: bool | None = None


def _validate(type_: str, min_severity: str):
    if type_ not in _VALID_TYPES:
        raise HTTPException(status_code=400, detail=f"type must be one of {_VALID_TYPES}.")
    if min_severity not in _SEVERITY_ORDER:
        raise HTTPException(status_code=400, detail=f"min_severity must be one of {_SEVERITY_ORDER}.")


@router.get("/api/integrations/notifications")
def list_integrations(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = (db.query(NotificationIntegration)
            .filter(NotificationIntegration.workspace_id == user.workspace_id)
            .order_by(NotificationIntegration.created_at.desc()).all())
    return [i.to_public_dict() for i in rows]


@router.post("/api/integrations/notifications")
def create_integration(
    req: CreateIntegrationRequest,
    user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    _validate(req.type, req.min_severity)
    try:
        notifications.check_destination(req.url.strip())
    except notifications.NotificationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    integration = NotificationIntegration(
        user_id=user.id, workspace_id=user.workspace_id, type=req.type, name=req.name.strip() or req.type.capitalize(),
        url=req.url.strip(), min_severity=req.min_severity,
    )
    db.add(integration)
    db.commit()
    db.refresh(integration)
    return integration.to_public_dict()


@router.patch("/api/integrations/notifications/{integration_id}")
def update_integration(
    integration_id: str,
    req: UpdateIntegrationRequest,
    user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    integration = db.query(NotificationIntegration).filter(
        NotificationIntegration.id == integration_id,
        NotificationIntegration.workspace_id == user.workspace_id,
    ).first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found.")
    if req.name is not None:
        integration.name = req.name.strip() or integration.name
    if req.min_severity is not None:
        if req.min_severity not in _SEVERITY_ORDER:
            raise HTTPException(status_code=400, detail=f"min_severity must be one of {_SEVERITY_ORDER}.")
        integration.min_severity = req.min_severity
    if req.active is not None:
        integration.active = req.active
    db.commit()
    db.refresh(integration)
    return integration.to_public_dict()


@router.delete("/api/integrations/notifications/{integration_id}")
def delete_integration(
    integration_id: str,
    user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    integration = db.query(NotificationIntegration).filter(
        NotificationIntegration.id == integration_id,
        NotificationIntegration.workspace_id == user.workspace_id,
    ).first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found.")
    db.delete(integration)
    db.commit()
    return {"message": "Integration removed."}


@router.post("/api/integrations/notifications/{integration_id}/test")
def test_integration(
    integration_id: str,
    user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    integration = db.query(NotificationIntegration).filter(
        NotificationIntegration.id == integration_id,
        NotificationIntegration.workspace_id == user.workspace_id,
    ).first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found.")

    fake_summary = {"risk_rating": "MEDIUM", "total_findings": 3, "critical": 0, "high": 1, "medium": 2, "low": 0}
    import os
    dashboard_url = os.getenv("DBAS_FRONTEND_URL", "http://localhost:8443")
    try:
        notifications.send(integration.type, integration.url, "https://example.com (test)", "test-scan-id", fake_summary, dashboard_url)
    except notifications.NotificationError as e:
        integration.last_status = "failed"
        integration.last_error = str(e)
        integration.last_triggered_at = datetime.now(timezone.utc)
        db.commit()
        raise HTTPException(status_code=502, detail=f"Test notification failed: {e}")

    integration.last_status = "success"
    integration.last_error = None
    integration.last_triggered_at = datetime.now(timezone.utc)
    db.commit()
    return {"message": "Test notification sent."}
