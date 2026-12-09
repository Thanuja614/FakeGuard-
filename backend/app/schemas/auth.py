"""Authentication, user profile, and RBAC schemas."""

from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, EmailStr, Field

from app.db.models import UserRole


class UserRegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=180)
    password: str = Field(min_length=8, max_length=128)
    role: UserRole = UserRole.CANDIDATE
    privacy_consent: bool = True


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserResponse(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    role: UserRole
    is_active: bool
    is_verified: bool
    privacy_consent: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserResponse


class RoleUpdateRequest(BaseModel):
    role: UserRole
    is_active: bool = True
    is_verified: bool = True
