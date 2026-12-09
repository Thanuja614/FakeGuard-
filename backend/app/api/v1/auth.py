"""Authentication, Registration, and Role-Based Access Control endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, FakeGuardError, ResourceNotFoundError
from app.core.security import (
    create_access_token,
    get_current_user,
    hash_password,
    require_roles,
    sanitize_text_input,
    verify_password,
)
from app.db.models import AdministratorProfile, User, UserRole
from app.db.session import get_db
from app.schemas.auth import (
    RoleUpdateRequest,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.services.audit_service import log_audit_event

router = APIRouter(prefix="/auth", tags=["Authentication & RBAC"])


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register_user(
    payload: UserRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    existing = db.query(User).filter(User.email == payload.email.lower()).first()
    if existing is not None:
        raise FakeGuardError("An account with this email already exists", error_code="EMAIL_EXISTS")

    # Prevent public self-registration as ADMIN unless no users exist yet (initial bootstrap)
    has_any_user = db.query(User.id).first() is not None
    assigned_role = payload.role
    if has_any_user and assigned_role == UserRole.ADMIN:
        assigned_role = UserRole.CANDIDATE

    user = User(
        email=payload.email.lower().strip(),
        full_name=sanitize_text_input(payload.full_name),
        hashed_password=hash_password(payload.password),
        role=assigned_role,
        is_active=True,
        is_verified=assigned_role == UserRole.ADMIN,
        privacy_consent=payload.privacy_consent,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.flush()

    if assigned_role == UserRole.ADMIN:
        db.add(AdministratorProfile(user_id=user.id, department="Platform Security"))

    log_audit_event(
        db,
        actor_user_id=user.id,
        action="user_registered",
        resource_type="user",
        resource_id=user.id,
        ip_address=request.client.host if request.client else None,
        details={"role": assigned_role.value},
    )
    db.commit()
    db.refresh(user)

    settings = get_settings()
    token = create_access_token(user.id, user.role)
    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.access_token_expire_minutes,
        user=UserResponse.model_validate(user),
    )


@router.post("/login", response_model=TokenResponse)
def login_user(
    payload: UserLoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    user = db.query(User).filter(User.email == payload.email.lower().strip()).first()
    if user is None or not verify_password(payload.password, user.hashed_password):
        log_audit_event(
            db,
            actor_user_id=user.id if user else None,
            action="user_login_failed",
            resource_type="user",
            ip_address=request.client.host if request.client else None,
            outcome="failure",
            details={"email": payload.email.lower()},
        )
        db.commit()
        raise AuthenticationError("Invalid email or password")

    if not user.is_active:
        raise AuthenticationError("Account is disabled by administrator")

    user.last_login_at = datetime.now(timezone.utc)
    log_audit_event(
        db,
        actor_user_id=user.id,
        action="user_login",
        resource_type="user",
        resource_id=user.id,
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(user)

    settings = get_settings()
    token = create_access_token(user.id, user.role)
    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.access_token_expire_minutes,
        user=UserResponse.model_validate(user),
    )


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)


@router.get("/users", response_model=list[UserResponse])
def list_users(
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> list[UserResponse]:
    users = db.query(User).order_by(User.id.desc()).limit(200).all()
    return [UserResponse.model_validate(u) for u in users]


@router.patch("/users/{user_id}/role", response_model=UserResponse)
def update_user_role(
    user_id: int,
    payload: RoleUpdateRequest,
    admin: User = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> UserResponse:
    target = db.get(User, user_id)
    if target is None:
        raise ResourceNotFoundError("User", user_id)

    target.role = payload.role
    target.is_active = payload.is_active
    target.is_verified = payload.is_verified
    if payload.role == UserRole.ADMIN and target.admin_profile is None:
        db.add(AdministratorProfile(user_id=target.id))

    log_audit_event(
        db,
        actor_user_id=admin.id,
        action="admin_update_user_role",
        resource_type="user",
        resource_id=target.id,
        details={"new_role": payload.role.value, "is_active": payload.is_active},
    )
    db.commit()
    db.refresh(target)
    return UserResponse.model_validate(target)
