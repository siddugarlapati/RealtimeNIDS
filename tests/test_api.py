"""
API endpoint integration tests for FastAPI backend.
"""
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_health_endpoints(async_client: AsyncClient):
    res = await async_client.get("/api/v1/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert "pipeline" in data

    ready_res = await async_client.get("/api/v1/ready")
    assert ready_res.status_code == 200
    ready_data = ready_res.json()
    assert "ready" in ready_data


@pytest.mark.asyncio
async def test_stats_endpoint(async_client: AsyncClient):
    res = await async_client.get("/api/v1/stats")
    assert res.status_code == 200
    data = res.json()
    assert "total_events" in data
    assert "severity_counts" in data
    assert "recent_alerts" in data


@pytest.mark.asyncio
async def test_auth_login(async_client: AsyncClient):
    # Test valid admin login
    res = await async_client.post(
        "/api/v1/auth/token",
        json={"username": "admin", "password": "admin_secure_pass_ids_2026"}
    )
    assert res.status_code == 200
    data = res.json()
    assert "access_token" in data
    assert data["role"] == "admin"

    # Test invalid login
    bad_res = await async_client.post(
        "/api/v1/auth/token",
        json={"username": "admin", "password": "wrong_password"}
    )
    assert bad_res.status_code == 401


@pytest.mark.asyncio
async def test_models_endpoints(async_client: AsyncClient, admin_headers: dict):
    res = await async_client.get("/api/v1/models/status")
    assert res.status_code == 200
    data = res.json()
    assert "active_model" in data
    assert "available_models" in data
    assert len(data["available_models"]) >= 2

    # Activate autoencoder with admin credentials
    act_res = await async_client.post(
        "/api/v1/models/autoencoder/activate",
        headers=admin_headers
    )
    assert act_res.status_code == 200
    assert act_res.json()["active_model"] == "autoencoder"

    # Switch back to isolation forest
    act_res_if = await async_client.post(
        "/api/v1/models/isolation_forest/activate",
        headers=admin_headers
    )
    assert act_res_if.status_code == 200
    assert act_res_if.json()["active_model"] == "isolation_forest"

    # Unauthorized activation attempt without token
    unauth_res = await async_client.post("/api/v1/models/autoencoder/activate")
    assert unauth_res.status_code == 401


@pytest.mark.asyncio
async def test_events_and_alerts_endpoints(async_client: AsyncClient):
    events_res = await async_client.get("/api/v1/events?limit=10")
    assert events_res.status_code == 200
    assert "events" in events_res.json()

    alerts_res = await async_client.get("/api/v1/alerts?limit=10")
    assert alerts_res.status_code == 200
    assert "alerts" in alerts_res.json()


@pytest.mark.asyncio
async def test_replay_status(async_client: AsyncClient):
    res = await async_client.get("/api/v1/replay/status")
    assert res.status_code == 200
    assert "is_running" in res.json()
