"""
Database session management and connection pooling for AI-IDS.
Supports PostgreSQL as primary production DB with automated SQLite fallback if requested.
"""
import logging
from typing import AsyncGenerator
from contextlib import asynccontextmanager
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import sessionmaker
from sqlalchemy import create_engine

from src.config import settings
from src.db.models import Base, User

logger = logging.getLogger("ai_ids.db")

# Format database URL for async driver if using postgresql or sqlite
def get_async_url(url: str) -> str:
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+psycopg://", 1)
    if url.startswith("sqlite://"):
        return url.replace("sqlite://", "sqlite+aiosqlite://", 1)
    return url

# Format database URL for sync driver (for migrations/sync ops)
def get_sync_url(url: str) -> str:
    if url.startswith("postgresql+psycopg://"):
        return url.replace("postgresql+psycopg://", "postgresql://", 1)
    if url.startswith("sqlite+aiosqlite://"):
        return url.replace("sqlite+aiosqlite://", "sqlite://", 1)
    return url

ASYNC_DB_URL = get_async_url(settings.DATABASE_URL)
SYNC_DB_URL = get_sync_url(settings.DATABASE_URL)

# Engines
# SQLite doesn't support pool_size
is_sqlite = "sqlite" in ASYNC_DB_URL
engine_kwargs = {"echo": False}
if not is_sqlite:
    engine_kwargs.update({
        "pool_size": 10,
        "max_overflow": 20,
        "pool_pre_ping": True,
        "pool_recycle": 3600
    })

async_engine = create_async_engine(ASYNC_DB_URL, **engine_kwargs)
async_session_factory = async_sessionmaker(
    bind=async_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False
)

sync_engine = create_engine(SYNC_DB_URL, **({"pool_pre_ping": True} if not is_sqlite else {}))
sync_session_factory = sessionmaker(bind=sync_engine, expire_on_commit=False)


async def init_db():
    """Initializes tables in database."""
    async with async_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("Database tables initialized successfully.")


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Dependency for injecting an async database session."""
    async with async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
