"""
Platform administration for a hosted (SaaS) Nyxel: the operator's view
across every customer workspace. Only admins of the default (operator's)
workspace in SaaS mode can reach it; everyone else gets 404, so the routes
don't advertise themselves.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from .db import get_db
from .dependencies import require_platform_admin
from .models import CreditEntry, PaymentOrder, ScanJob, ScanRecord, User, Workspace
from .workspaces import default_workspace_id
from .. import billing

router = APIRouter()


class CreditAdjustRequest(BaseModel):
    delta: int
    note: str = "Manual adjustment"


class SuspendRequest(BaseModel):
    suspended: bool
    reason: str = ""


def _iso(dt) -> Optional[str]:
    return dt.isoformat() if dt else None


@router.get("/api/platform/overview")
def overview(_: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    since = datetime.now(timezone.utc) - timedelta(days=30)
    revenue = (db.query(PaymentOrder.currency, func.sum(PaymentOrder.amount))
               .filter(PaymentOrder.status == "paid").group_by(PaymentOrder.currency).all())
    revenue_30d = (db.query(PaymentOrder.currency, func.sum(PaymentOrder.amount))
                   .filter(PaymentOrder.status == "paid", PaymentOrder.paid_at >= since)
                   .group_by(PaymentOrder.currency).all())
    return {
        "workspaces": db.query(Workspace).count(),
        "users": db.query(User).count(),
        "signups_30d": db.query(Workspace).filter(Workspace.created_at >= since).count(),
        "scans_30d": db.query(ScanRecord).filter(ScanRecord.created_at >= since).count(),
        "running_scans": db.query(ScanJob).filter(ScanJob.status == "running").count(),
        "queued_scans": db.query(ScanJob).filter(ScanJob.status == "queued").count(),
        "revenue": {c: int(a or 0) for c, a in revenue},
        "revenue_30d": {c: int(a or 0) for c, a in revenue_30d},
    }


@router.get("/api/platform/workspaces")
def list_workspaces(q: str = "", _: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    query = db.query(Workspace)
    if q.strip():
        like = f"%{q.strip().lower()}%"
        member_ws = db.query(User.workspace_id).filter(func.lower(User.email).like(like))
        query = query.filter((func.lower(Workspace.name).like(like)) | (Workspace.id.in_(member_ws)))
    workspaces = query.order_by(Workspace.created_at.desc()).limit(200).all()
    ids = [w.id for w in workspaces]
    members = dict(db.query(User.workspace_id, func.count(User.id)).filter(User.workspace_id.in_(ids))
                   .group_by(User.workspace_id).all())
    balances = dict(db.query(CreditEntry.workspace_id, func.coalesce(func.sum(CreditEntry.delta), 0))
                    .filter(CreditEntry.workspace_id.in_(ids)).group_by(CreditEntry.workspace_id).all())
    scan_counts = dict(db.query(ScanRecord.workspace_id, func.count(ScanRecord.scan_id))
                       .filter(ScanRecord.workspace_id.in_(ids)).group_by(ScanRecord.workspace_id).all())
    owners = {}
    for u in (db.query(User).filter(User.workspace_id.in_(ids), User.role == "admin")
              .order_by(User.created_at).all()):
        owners.setdefault(u.workspace_id, u.email)
    operator_ws = default_workspace_id(db)
    return [{
        "id": w.id,
        "name": w.name,
        "created_at": _iso(w.created_at),
        "owner_email": owners.get(w.id),
        "members": members.get(w.id, 0),
        "balance": int(balances.get(w.id, 0)),
        "scans": scan_counts.get(w.id, 0),
        "suspended": w.suspended_at is not None,
        "is_operator": w.id == operator_ws,
    } for w in workspaces]


@router.get("/api/platform/workspaces/{workspace_id}")
def workspace_detail(workspace_id: str, _: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    ws = db.get(Workspace, workspace_id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Workspace not found.")
    users = db.query(User).filter(User.workspace_id == ws.id).order_by(User.created_at).all()
    ledger = (db.query(CreditEntry).filter(CreditEntry.workspace_id == ws.id)
              .order_by(CreditEntry.created_at.desc()).limit(50).all())
    jobs = (db.query(ScanJob).filter(ScanJob.workspace_id == ws.id)
            .order_by(ScanJob.created_at.desc()).limit(20).all())
    payments = (db.query(PaymentOrder).filter(PaymentOrder.workspace_id == ws.id)
                .order_by(PaymentOrder.created_at.desc()).limit(20).all())
    return {
        "id": ws.id,
        "name": ws.name,
        "created_at": _iso(ws.created_at),
        "suspended_at": _iso(ws.suspended_at),
        "suspended_reason": ws.suspended_reason,
        "is_operator": ws.id == default_workspace_id(db),
        "balance": billing.balance(db, ws.id),
        "members": [{**u.to_public_dict(), "workspace": None} for u in users],
        "ledger": [e.to_public_dict() for e in ledger],
        "scans": [{"id": j.id, "type": j.scan_type, "target": j.target, "status": j.status,
                   "operator": j.operator, "credits": j.credits_charged, "error": j.error,
                   "created_at": _iso(j.created_at), "finished_at": _iso(j.finished_at)} for j in jobs],
        "payments": [p.to_public_dict() for p in payments],
    }


@router.post("/api/platform/workspaces/{workspace_id}/credits")
def adjust_credits(workspace_id: str, req: CreditAdjustRequest,
                   admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    if db.get(Workspace, workspace_id) is None:
        raise HTTPException(status_code=404, detail="Workspace not found.")
    if req.delta == 0:
        raise HTTPException(status_code=400, detail="Enter a non-zero number of credits.")
    current = billing.balance(db, workspace_id)
    if current + req.delta < 0:
        raise HTTPException(status_code=400, detail=f"The workspace has {current} credits; it can't go negative.")
    billing.add_credits(db, workspace_id, req.delta, "manual", note=(req.note or "Manual adjustment")[:200],
                        created_by_id=admin.id)
    db.commit()
    return {"balance": billing.balance(db, workspace_id)}


@router.post("/api/platform/workspaces/{workspace_id}/suspend")
def suspend_workspace(workspace_id: str, req: SuspendRequest, request: Request,
                      _: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    ws = db.get(Workspace, workspace_id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Workspace not found.")
    if ws.id == default_workspace_id(db):
        raise HTTPException(status_code=400, detail="The operator workspace can't be suspended.")
    if req.suspended:
        ws.suspended_at = datetime.now(timezone.utc)
        ws.suspended_reason = (req.reason or "")[:300] or None
    else:
        ws.suspended_at = None
        ws.suspended_reason = None
    db.commit()
    stopped = 0
    hook = getattr(request.app.state, "on_workspace_suspended", None)
    if req.suspended and callable(hook):
        stopped = hook(ws.id)
    return {"suspended": ws.suspended_at is not None, "scans_stopped": stopped}
