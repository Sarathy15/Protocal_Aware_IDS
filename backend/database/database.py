"""SQLAlchemy database engine, session management, and health check."""

from __future__ import annotations

import logging
from typing import Generator

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import get_settings

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    """Base declarative class for all ORM models."""


settings = get_settings()
_is_sqlite = settings.database_url.startswith("sqlite")

engine_kwargs = {"pool_pre_ping": True}
if _is_sqlite:
    engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    engine_kwargs["pool_size"] = 10
    engine_kwargs["max_overflow"] = 20
    engine_kwargs["connect_args"] = {"connect_timeout": 5}

engine = create_engine(settings.database_url, **engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_db_connection() -> tuple[bool, str | None]:
    """Verify database connectivity without crashing app startup."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, None
    except Exception as exc:
        logger.warning("Database connection check failed: %s", exc)
        return False, str(exc)[:300]


def init_db() -> tuple[bool, str | None]:
    """Create database tables if database is reachable."""
    from backend.database import models  # noqa: F401 - register ORM models

    try:
        Base.metadata.create_all(bind=engine)
        return True, None
    except Exception as exc:
        logger.warning("Database initialization skipped/failed: %s", exc)
        return False, str(exc)[:300]

