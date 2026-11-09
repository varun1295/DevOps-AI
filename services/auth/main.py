from argon2 import PasswordHasher
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, EmailStr, Field

pswd_hasher= PasswordHasher()
app = FastAPI(title="Auth Service", description="This service is responsible for authentication and authorization.", version="1.0.0")
users: dict[str, str] = {}

class SignUpRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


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
def signup(data: SignUpRequest):
    email = data.email.lower()
    if email in users:
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists.")
    users[email] = pswd_hasher.hash(data.password)
    return UserResponse(email=email)