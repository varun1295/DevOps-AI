import os
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from uuid import UUID, uuid7

import jwt

ALGORITHM = "RS256"
ISSUER = "devops-ai-auth"
AUDIENCE = "devops-ai"
ACCESS_TOKEN_TTL = timedelta(minutes=15)


@lru_cache
def get_jwt_private_key() -> str:
    path = os.environ.get("JWT_PRIVATE_KEY_PATH")
    if not path:
        raise RuntimeError("JWT_PRIVATE_KEY_PATH environment variable is not set.")
    return Path(path).read_text()


@lru_cache
def get_jwt_public_key() -> str:
    path = os.environ.get("JWT_PUBLIC_KEY_PATH")
    if not path:
        raise RuntimeError("JWT_PUBLIC_KEY_PATH environment variable is not set.")
    return Path(path).read_text()


def create_access_token(user_id: UUID) -> str:
    # Computed once so iat and exp are exactly ACCESS_TOKEN_TTL apart.
    now = datetime.now(UTC)
    claims = {
        "sub": str(user_id),  # stable user id; never put email/PII in a JWT (it's only encoded)
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + ACCESS_TOKEN_TTL,
    }
    return jwt.encode(claims, get_jwt_private_key(), algorithm=ALGORITHM)


def verify_access_token(token: str) -> dict:
    return jwt.decode(
        token,
        get_jwt_public_key(),
        algorithms=[ALGORITHM],
        audience=AUDIENCE,
        issuer=ISSUER,
        options={"require": ["sub", "iss", "aud", "iat", "exp"]},
    )


def check_jwt_keys() -> None:
    # Fail fast at startup: prove the configured keys work with a sign -> verify round trip.
    # Catches missing files, invalid PEM content and a private/public key mismatch in one go.
    try:
        verify_access_token(create_access_token(uuid7()))
    except (OSError, ValueError, jwt.PyJWTError) as exc:
        raise RuntimeError(f"JWT keys are misconfigured: {exc}") from exc
