"""
Authentication router: login and token issuance.
"""
from fastapi import APIRouter, HTTPException, status
from src.config import settings
from src.api.auth import create_access_token
from src.api.schemas import LoginPayload, TokenResponse

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/token", response_model=TokenResponse)
async def login_for_access_token(payload: LoginPayload):
    """Authenticates admin or analyst credentials and returns a JWT token."""
    # Check default configured admin
    if payload.username == settings.ADMIN_USERNAME and payload.password == settings.ADMIN_PASSWORD:
        token = create_access_token({"sub": payload.username, "role": "admin"})
        return TokenResponse(access_token=token, role="admin", username=payload.username)

    # Demo analyst account for quick testing
    if payload.username == "analyst" and payload.password == "analyst123":
        token = create_access_token({"sub": payload.username, "role": "analyst"})
        return TokenResponse(access_token=token, role="analyst", username=payload.username)

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect username or password",
        headers={"WWW-Authenticate": "Bearer"},
    )
