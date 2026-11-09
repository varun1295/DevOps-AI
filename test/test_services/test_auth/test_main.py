import pytest
from fastapi.testclient import TestClient

from services.auth.main import app, pswd_hasher, users


auth_svc = TestClient(app)

VALID_EMAIL = "alice@example.com"
VALID_PASSWORD = "correct-horse-battery"


@pytest.fixture(autouse=True)
def clear_users():
    """Reset the in-memory user store so tests don't leak state into each other."""
    users.clear()
    yield
    users.clear()


def signup(email=VALID_EMAIL, password=VALID_PASSWORD):
    return auth_svc.post("/signup", json={"email": email, "password": password})


def test_health():
    """
    Test the health check endpoint of the Auth service.

    This test sends a GET request to the /health endpoint and verifies that the response
    status code is 200 and the returned JSON matches the expected health status.

    Returns:
        None
    """
    response = auth_svc.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "Auth Service"}


# --- /signup: success ---------------------------------------------------------

def test_signup_creates_user():
    response = signup()

    assert response.status_code == 201
    assert response.json() == {"email": VALID_EMAIL}
    assert VALID_EMAIL in users


def test_signup_response_does_not_leak_password():
    body = signup().json()

    assert "password" not in body
    assert VALID_PASSWORD not in str(body)


def test_signup_stores_argon2_hash_not_plaintext():
    signup()
    stored = users[VALID_EMAIL]

    assert stored != VALID_PASSWORD
    assert stored.startswith("$argon2")
    assert pswd_hasher.verify(stored, VALID_PASSWORD)


def test_signup_normalizes_email_to_lowercase():
    response = signup(email="Alice@Example.COM")

    assert response.status_code == 201
    assert response.json() == {"email": VALID_EMAIL}
    assert list(users) == [VALID_EMAIL]


# --- /signup: duplicates ------------------------------------------------------

def test_signup_duplicate_email_returns_409():
    signup()
    response = signup()

    assert response.status_code == 409
    assert response.json() == {"detail": "An account with this email already exists."}


def test_signup_duplicate_check_is_case_insensitive():
    signup(email=VALID_EMAIL)
    response = signup(email="ALICE@example.com")

    assert response.status_code == 409
    assert len(users) == 1


def test_signup_duplicate_does_not_overwrite_existing_password():
    signup(password=VALID_PASSWORD)
    original_hash = users[VALID_EMAIL]

    signup(password="a-different-password")

    assert users[VALID_EMAIL] == original_hash


# --- /signup: validation ------------------------------------------------------

@pytest.mark.parametrize("password", ["a" * 12, "a" * 128])
def test_signup_accepts_password_length_boundaries(password):
    assert signup(password=password).status_code == 201


@pytest.mark.parametrize("password", ["", "a" * 11, "a" * 129])
def test_signup_rejects_password_outside_length_limits(password):
    response = signup(password=password)

    assert response.status_code == 422
    assert users == {}


@pytest.mark.parametrize(
    "email",
    ["not-an-email", "missing-at.example.com", "alice@", "@example.com", ""],
)
def test_signup_rejects_invalid_email(email):
    response = signup(email=email)

    assert response.status_code == 422
    assert users == {}


@pytest.mark.parametrize(
    "payload",
    [{}, {"email": VALID_EMAIL}, {"password": VALID_PASSWORD}],
)
def test_signup_rejects_missing_fields(payload):
    response = auth_svc.post("/signup", json=payload)

    assert response.status_code == 422
    assert users == {}
