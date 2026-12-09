"""Security utilities: password hashing, JWT tokens, RBAC, XSS sanitization, and PII redaction."""

from __future__ import annotations

import html
import re
from datetime import datetime, timedelta, timezone
from typing import Callable

import bcrypt
import jwt
from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.db.models import User, UserRole
from app.db.session import get_db


bearer_scheme = HTTPBearer(auto_error=False)

EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_REGEX = re.compile(r"(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)?\d{3}[\s.-]?\d{4}")
SSN_LIKE_REGEX = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
SCRIPT_TAG_REGEX = re.compile(r"<\s*script[^>]*>.*?<\s*/\s*script\s*>", re.IGNORECASE | re.DOTALL)


def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(user_id: int, role: UserRole, expires_minutes: int | None = None) -> str:
    settings = get_settings()
    expire_delta = timedelta(minutes=expires_minutes or settings.access_token_expire_minutes)
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "role": role.value,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int((now + expire_delta).timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict:
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.jwt_algorithm])
        if payload.get("type") != "access":
            raise AuthenticationError("Invalid token type")
        return payload
    except jwt.PyJWTError as exc:
        raise AuthenticationError(f"Invalid or expired token: {exc}") from exc


def sanitize_text_input(text: str) -> str:
    """Strip script payloads and escape dangerous HTML markers while keeping readable text."""
    cleaned = SCRIPT_TAG_REGEX.sub("", text)
    cleaned = html.escape(cleaned, quote=False)
    return cleaned.strip()


def redact_candidate_pii(text: str) -> tuple[str, dict[str, int]]:
    """Mask email addresses, phone numbers, and government ID patterns in resume text."""
    email_count = len(EMAIL_REGEX.findall(text))
    phone_count = len(PHONE_REGEX.findall(text))
    ssn_count = len(SSN_LIKE_REGEX.findall(text))

    redacted = EMAIL_REGEX.sub("[REDACTED_EMAIL]", text)
    redacted = SSN_LIKE_REGEX.sub("[REDACTED_ID]", redacted)
    redacted = PHONE_REGEX.sub("[REDACTED_PHONE]", redacted)
    return redacted, {
        "emails_redacted": email_count,
        "phones_redacted": phone_count,
        "ids_redacted": ssn_count,
    }


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        raise AuthenticationError("Authentication credentials were not provided")
    payload = decode_access_token(credentials.credentials)
    try:
        user_id = int(payload["sub"])
    except (KeyError, ValueError) as exc:
        raise AuthenticationError("Malformed authentication subject") from exc

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise AuthenticationError("User account is inactive or does not exist")
    return user


def get_optional_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User | None:
    if credentials is None or not credentials.credentials:
        return None
    return get_current_user(credentials=credentials, db=db)


def require_roles(*allowed_roles: UserRole) -> Callable[[User], User]:
    """Dependency factory enforcing Role-Based Access Control."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise AuthorizationError(
                f"Role '{current_user.role.value}' is not authorized for this resource"
            )
        return current_user

    return _checker
