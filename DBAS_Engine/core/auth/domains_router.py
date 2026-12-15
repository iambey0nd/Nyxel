"""
Domain registration + ownership-verification API.

See core/auth/models.py's Domain docstring and core/domain_verification.py
for why this exists and how the three verification methods work. A domain
is registered once, verified once (by whichever of the three methods is
easiest to add), and then reusable as a scan target from then on --
server.py's /api/scan/start checks this table before running a DAST scan
against any public-hostname target.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .db import get_db
from .models import User, Domain
from .dependencies import get_current_user, require_role
from ..domain_verification import generate_token, normalize_hostname, is_public_hostname, run_check
from .workspaces import SCAN_HEADER_NAME, scan_header_secret
from datetime import datetime, timezone

router = APIRouter()


class RegisterDomainRequest(BaseModel):
    hostname: str


class VerifyDomainRequest(BaseModel):
    method: str  # "dns" | "file" | "meta"


@router.get("/api/domains")
def list_domains(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(Domain).filter(Domain.workspace_id == user.workspace_id).order_by(Domain.created_at.desc()).all()
    return [d.to_public_dict() for d in rows]


@router.post("/api/domains")
def register_domain(
    req: RegisterDomainRequest,
    user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    host = normalize_hostname(req.hostname)
    if not host:
        raise HTTPException(status_code=400, detail="Enter a valid hostname (e.g. 'example.com').")
    if not is_public_hostname(host):
        raise HTTPException(
            status_code=400,
            detail=f"'{host}' looks like a local/private/internal address, not a public domain — "
                   "ownership verification only applies to real internet-facing hostnames. Use the "
                   "self-declared or signed-file authorization option for internal targets instead.",
        )
    existing = db.query(Domain).filter(Domain.hostname == host, Domain.workspace_id == user.workspace_id).first()
    if existing:
        return existing.to_public_dict()

    # Each workspace gets its own token and proves ownership itself.
    domain = Domain(hostname=host, owner_id=user.id, workspace_id=user.workspace_id, verification_token=generate_token())
    db.add(domain)
    db.commit()
    db.refresh(domain)
    return domain.to_public_dict()


@router.post("/api/domains/{domain_id}/verify")
def verify_domain(
    domain_id: str,
    req: VerifyDomainRequest,
    user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    domain = db.query(Domain).filter(Domain.id == domain_id, Domain.workspace_id == user.workspace_id).first()
    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found.")

    ok, detail = run_check(req.method, domain.hostname, domain.verification_token)
    if ok:
        domain.verified = True
        domain.verification_method = req.method
        domain.verified_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(domain)

    return {**domain.to_public_dict(), "check_passed": ok, "message": detail}


@router.delete("/api/domains/{domain_id}")
def delete_domain(domain_id: str, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    domain = db.query(Domain).filter(Domain.id == domain_id, Domain.workspace_id == user.workspace_id).first()
    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found.")
    db.delete(domain)
    db.commit()
    return {"message": "Domain removed."}


@router.get("/api/workspace/scan-header")
def get_scan_header(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The header this workspace's scans send to their targets. Customers
    add a firewall rule trusting it so bot protection lets scans through."""
    return {"name": SCAN_HEADER_NAME, "value": scan_header_secret(db, user.workspace_id)}


@router.post("/api/workspace/scan-header/rotate")
def rotate_scan_header(user: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    """New value; the old one stops being sent (update the firewall rule)."""
    return {"name": SCAN_HEADER_NAME, "value": scan_header_secret(db, user.workspace_id, rotate=True)}
