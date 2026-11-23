"""
Database connection for Nyxel's own application data (user accounts, roles,
invites) — separate from everything else Nyxel persists (scan reports,
audit_log.jsonl, history_db.json), which stay file-based on purpose: those
are per-scan artifacts meant to be read directly off disk, archived, or
shipped to a client. User accounts are relational, shared, mutable state —
the one thing in this codebase that actually warrants a real database
instead of another JSON file.

Connects to Postgres via DATABASE_URL (see docker-compose.dev.yml at the
repo root for a local dev instance). No migration framework (Alembic) yet —
tables are created with Base.metadata.create_all() on startup, which is
fine for the current single-table-family schema but won't handle schema
changes gracefully once real user data exists; add Alembic before that
becomes a problem.
"""
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

DATABASE_URL = os.getenv(
    "DBAS_DATABASE_URL",
    "postgresql://dbas:dbas_dev_password@localhost:5433/dbas",
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """FastAPI dependency: yields a DB session, always closed after the request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Creates all tables that don't exist yet. Call once at server startup."""
    from . import models  # noqa: F401 — import registers models on Base.metadata
    from sqlalchemy import text
    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        # create_all never alters an existing table; columns added after a
        # table first shipped are added here until Alembic exists.
        conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS sessions_valid_after TIMESTAMPTZ"))
        conn.execute(text("DELETE FROM revoked_tokens WHERE expires_at < now()"))
