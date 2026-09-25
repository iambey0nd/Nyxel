"""
SQLAlchemy models for DBAS's user/team accounts.

Roles (matching the original product spec's "Team Management" page):
  admin   — full access: run scans, manage authorization records, invite/
            remove users, change roles.
  analyst — run scans, view/manage findings and reports. Cannot manage team.
  viewer  — read-only: view scans, reports, findings. Cannot start/stop
            scans or touch team management.
"""
import uuid
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import Column, String, Boolean, DateTime, ForeignKey
from sqlalchemy.orm import relationship

from .db import Base

ROLES = ("admin", "analyst", "viewer")
INVITE_EXPIRY_DAYS = 7


def _uuid() -> str:
    return uuid.uuid4().hex


class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=_uuid)
    email = Column(String, unique=True, nullable=False, index=True)
    name = Column(String, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, nullable=False, default="viewer")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    def to_public_dict(self) -> dict:
        """Never include hashed_password — this is what any API response
        that touches a User should serialize, full stop."""
        return {
            "id": self.id,
            "email": self.email,
            "name": self.name,
            "role": self.role,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Invite(Base):
    __tablename__ = "invites"

    id = Column(String, primary_key=True, default=_uuid)
    email = Column(String, nullable=False, index=True)
    role = Column(String, nullable=False, default="viewer")
    token = Column(String, unique=True, nullable=False, default=lambda: secrets.token_urlsafe(32))
    invited_by_id = Column(String, ForeignKey("users.id"), nullable=True)
    invited_by = relationship("User")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc) + timedelta(days=INVITE_EXPIRY_DAYS),
    )
    accepted_at = Column(DateTime(timezone=True), nullable=True)

    def is_valid(self) -> bool:
        if self.accepted_at is not None:
            return False
        expires_at = self.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) < expires_at

    def to_public_dict(self) -> dict:
        return {
            "id": self.id,
            "email": self.email,
            "role": self.role,
            "invited_by": self.invited_by.name if self.invited_by else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "accepted": self.accepted_at is not None,
        }


class Domain(Base):
    """
    A registered target domain and its ownership-verification state.

    DBAS previously had no technical proof that whoever launched a scan
    actually controlled the target -- "authorization" was either free-text
    self-declaration or a locally-signed file (see core/authorization.py),
    neither of which touches the target itself. This closes that gap the
    same way Google Search Console / Let's Encrypt / Bing Webmaster Tools
    do: register a domain, get a one-time token, prove control of it via
    DNS TXT record, a well-known file, or a <meta> tag -- see
    core/domain_verification.py for the actual checks. A domain only needs
    to be verified once; server.py's /api/scan/start then requires any
    public-hostname DAST target to match an already-verified row here
    before it will scan it. This does NOT apply to IP/localhost/internal
    targets, which have no DNS/web presence to verify against -- those
    still go through the existing self-declared/signed-file authorization.
    """
    __tablename__ = "domains"

    id = Column(String, primary_key=True, default=_uuid)
    hostname = Column(String, unique=True, nullable=False, index=True)
    owner_id = Column(String, ForeignKey("users.id"), nullable=False)
    owner = relationship("User")
    verification_token = Column(String, nullable=False, default=lambda: secrets.token_hex(16))
    verification_method = Column(String, nullable=True)  # "dns" | "file" | "meta", set once verified
    verified = Column(Boolean, nullable=False, default=False)
    verified_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    def to_public_dict(self) -> dict:
        return {
            "id": self.id,
            "hostname": self.hostname,
            "owner": self.owner.name if self.owner else None,
            "verification_token": self.verification_token,
            "verification_method": self.verification_method,
            "verified": self.verified,
            "verified_at": self.verified_at.isoformat() if self.verified_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
