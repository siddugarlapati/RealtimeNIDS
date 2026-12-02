"""
Pytest configuration and shared fixtures for AI-IDS.
"""
import os
import pytest
import asyncio
from httpx import AsyncClient, ASGITransport

os.environ["ENVIRONMENT"] = "test"
os.environ["TELEMETRY_MODE"] = "sample"

from src.config import settings
from src.db.session import init_db
from src.api.main import app
from src.api.auth import create_access_token


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    asyncio.run(init_db())
    yield


@pytest.fixture
async def async_client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client


@pytest.fixture
def admin_headers():
    token = create_access_token({"sub": "admin", "role": "admin"})
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def analyst_headers():
    token = create_access_token({"sub": "analyst", "role": "analyst"})
    return {"Authorization": f"Bearer {token}"}
