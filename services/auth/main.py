from contextlib import asynccontextmanager
from typing import Annotated

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from services.auth.db import Base, get_db, get_engine
from services.auth.models import User

pswd_hasher = PasswordHasher()
# Verified when the email doesn't exist, so a login takes the same time either way.
DUMMY_HASH = pswd_hasher.hash("dummy-password-used-only-for-timing")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Creates missing tables at startup. Temporary: replaced by Alembic migrations in Step 3.
    Base.metadata.create_all(get_engine())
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
    email = data.email.lower()
    user = User(email=email, password_hash=pswd_hasher.hash(data.password))
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        # "from None": a duplicate is expected, and the database error text contains
        # the email address, which must not end up in tracebacks or logs.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from None
    return UserResponse(email=email)


@app.post("/login")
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
