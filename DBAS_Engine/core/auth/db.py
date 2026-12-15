"""
Database connection for Nyxel's application data: workspaces, user
accounts, roles, invites, domains, integrations, email tokens, and which
workspace each finished scan belongs to (scan_records). Report files
themselves (PDF/JSON, PoC scripts, audit_log.jsonl) stay on disk under
reports/; reports/history_db.json is still written for the CLI.

Connects to Postgres via DBAS_DATABASE_URL (see docker-compose.dev.yml at
the repo root for a local dev instance). No migration framework (Alembic)
yet -- init_db() creates missing tables and applies the few in-place
column changes by hand; add Alembic before the schema changes much more.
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


def _column_exists(conn, table: str, column: str) -> bool:
    from sqlalchemy import text
    return conn.execute(text(
        "SELECT 1 FROM information_schema.columns WHERE table_name = :t AND column_name = :c"
    ), {"t": table, "c": column}).first() is not None


def init_db():
    """Creates missing tables and applies the small in-place migrations
    below. Call once at server startup; safe to run repeatedly."""
    from . import models  # noqa: F401 — import registers models on Base.metadata
    from sqlalchemy import text
    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        # create_all never alters an existing table; columns added after a
        # table first shipped are added here until Alembic exists.
        conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS sessions_valid_after TIMESTAMPTZ"))

        # Accounts that predate email verification are treated as verified:
        # only set on the run that adds the column, never afterwards, or a
        # restart would silently verify every new sign-up.
        if not _column_exists(conn, "users", "email_verified_at"):
            conn.execute(text("ALTER TABLE users ADD COLUMN email_verified_at TIMESTAMPTZ"))
            conn.execute(text("UPDATE users SET email_verified_at = COALESCE(created_at, now())"))

        conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS terms_accepted_at TIMESTAMPTZ"))

        for table in ("users", "invites", "domains", "notification_integrations"):
            conn.execute(text(
                f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS workspace_id VARCHAR REFERENCES workspaces(id)"))
            conn.execute(text(
                f"CREATE INDEX IF NOT EXISTS ix_{table}_workspace_id ON {table} (workspace_id)"))

        conn.execute(text("ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS suspended_at TIMESTAMPTZ"))
        conn.execute(text("ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS suspended_reason VARCHAR"))
        conn.execute(text("ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS scan_header_secret VARCHAR"))

        # Domains used to be globally unique by hostname; ownership is now
        # proven per workspace.
        conn.execute(text("DROP INDEX IF EXISTS ix_domains_hostname"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_domains_hostname ON domains (hostname)"))
        conn.execute(text("""
            DO $$ BEGIN
                ALTER TABLE domains ADD CONSTRAINT uq_domains_workspace_hostname UNIQUE (workspace_id, hostname);
            EXCEPTION WHEN duplicate_object OR duplicate_table THEN NULL; END $$;
        """))

        # Everything created before workspaces existed belongs to the
        # original team: put it in one workspace.
        orphaned = conn.execute(text(
            "SELECT 1 FROM users WHERE workspace_id IS NULL LIMIT 1")).first()
        if orphaned:
            ws_id = conn.execute(text(
                "SELECT id FROM workspaces ORDER BY created_at LIMIT 1")).scalar()
            if not ws_id:
                import uuid
                ws_id = uuid.uuid4().hex
                conn.execute(text(
                    "INSERT INTO workspaces (id, name, created_at) VALUES (:id, :name, now())"),
                    {"id": ws_id, "name": os.getenv("NYXEL_DEFAULT_WORKSPACE_NAME", "Default workspace")})
            for table in ("users", "invites", "domains", "notification_integrations"):
                conn.execute(text(f"UPDATE {table} SET workspace_id = :ws WHERE workspace_id IS NULL"), {"ws": ws_id})

        conn.execute(text("DELETE FROM revoked_tokens WHERE expires_at < now()"))
        conn.execute(text("DELETE FROM email_tokens WHERE expires_at < now() - interval '7 days'"))
