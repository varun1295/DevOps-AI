from contextlib import asynccontextmanager
from typing import Annotated
from uuid import UUID

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from services.auth.db import get_db
from services.auth.models import User
from services.auth.tokens import (
    ACCESS_TOKEN_TTL,
    check_jwt_keys,
    create_access_token,
    verify_access_token,
)

pswd_hasher = PasswordHasher()
DUMMY_HASH = pswd_hasher.hash("dummy-password-used-only-for-timing")
bearer_scheme = HTTPBearer(auto_error=False)


@asynccontextmanager
async def lifespan(app: FastAPI):
    check_jwt_keys()  # fail fast: no traffic until signing and verifying both work
    # The schema is owned by Alembic: run `alembic upgrade head` before starting the app.
    yield


app = FastAPI(
    title="Auth Service",
    description="This service is responsible for authentication and authorization.",
    version="1.0.0",
    lifespan=lifespan,
)


class SignUpRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


class UserResponse(BaseModel):
    email: EmailStr


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - token type label, not a secret
    expires_in: int


@app.get("/health")
def health():
    """
    Health check endpoint for the Auth service.

    Returns:
        dict: JSON response indicating service health status.
    """
    return {"status": "ok", "service": "Auth Service"}


@app.post("/signup", status_code=status.HTTP_201_CREATED, response_model=UserResponse)
def signup(data: SignUpRequest, db: Annotated[Session, Depends(get_db)]):
    """
    Endpoint to register a new user.
    """
    email = data.email.lower()
    user = User(email=email, password_hash=pswd_hasher.hash(data.password))
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from None
    return UserResponse(email=email)


@app.post("/login", response_model=TokenResponse)
def login(data: LoginRequest, db: Annotated[Session, Depends(get_db)]):
    user = db.scalar(select(User).where(User.email == data.email.lower()))

    try:
        pswd_hasher.verify(user.password_hash if user else DUMMY_HASH, data.password)
    except VerifyMismatchError:
        user = None

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    return TokenResponse(
        access_token=create_access_token(user.id),
        expires_in=int(ACCESS_TOKEN_TTL.total_seconds()),
    )


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None:
        raise unauthorized

    try:
        claims = verify_access_token(credentials.credentials)
        user_id = UUID(claims["sub"])
    except jwt.InvalidTokenError, ValueError:
        raise unauthorized from None

    user = db.get(User, user_id)
    if user is None:
        raise unauthorized
    return user


@app.get("/me", response_model=UserResponse)
def read_verified_user(user: Annotated[User, Depends(get_current_user)]):
    return UserResponse(email=user.email)
