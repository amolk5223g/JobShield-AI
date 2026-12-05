"""Authentication & JWT utilities for JobShield AI user accounts."""

from __future__ import annotations

import base64
import hashlib
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import bcrypt
import jwt
from fastapi import Header, HTTPException, Request


def _jwt_secret() -> str:
    env_secret = (os.getenv("JWT_SECRET") or "").strip()
    if env_secret:
        return env_secret
    # Derive deterministic fallback from server configuration so dev restarts do not drop sessions
    seed = (
        os.getenv("SUPABASE_KEY")
        or os.getenv("DATABASE_URL")
        or "jobshield-local-dev-secret-change-in-production"
    )
    return hashlib.sha256(f"jobshield-jwt::{seed}".encode("utf-8")).hexdigest()


def _prehash_password(password: str) -> bytes:
    """SHA-256 base64 pre-hash (44 ASCII bytes) so bcrypt never hits its 72-byte limit."""
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)


def hash_password(password: str) -> str:
    hashed = bcrypt.hashpw(_prehash_password(password), bcrypt.gensalt(rounds=12))
    return hashed.decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(_prehash_password(password), password_hash.encode("ascii"))
    except Exception:
        return False


def create_access_token(user_id: str, email: str, expires_days: int = 7) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "email": email,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(days=expires_days)).timestamp()),
    }
    return jwt.encode(payload, _jwt_secret(), algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        data = jwt.decode(token, _jwt_secret(), algorithms=["HS256"])
        if not isinstance(data, dict) or not data.get("sub"):
            raise HTTPException(status_code=401, detail="Invalid authentication token.")
        return data
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=401, detail="Session expired. Please sign in again.") from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail="Invalid authentication token.") from exc


def public_user_dict(row: dict[str, Any]) -> dict[str, Any]:
    """Strip sensitive fields and normalize user metadata for API responses."""
    return {
        "id": str(row["id"]),
        "email": str(row["email"]),
        "full_name": str(row.get("full_name") or ""),
        "headline": str(row.get("headline") or ""),
        "location": str(row.get("location") or ""),
        "target_roles": list(row.get("target_roles") or []),
        "skills": list(row.get("skills") or []),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


def _extract_bearer(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(status_code=401, detail="Malformed Authorization header.")
    return parts[1].strip()


def get_optional_current_user(
    request: Request,
    authorization: Optional[str] = Header(default=None),
) -> Optional[dict[str, Any]]:
    token = _extract_bearer(authorization)
    if not token:
        return None
    claims = decode_access_token(token)
    db = request.app.state.db
    user = db.get_user_by_id(str(claims["sub"]))
    if not user:
        raise HTTPException(status_code=401, detail="User account no longer exists.")
    return public_user_dict(user)


def require_current_user(
    request: Request,
    authorization: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    user = get_optional_current_user(request, authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required. Please sign in.")
    return user
