import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import func, select

from services.auth.main import pswd_hasher
from services.auth.models import User
from services.auth.tokens import ALGORITHM, AUDIENCE, ISSUER, get_jwt_private_key

VALID_EMAIL = "alice@example.com"
VALID_PASSWORD = "correct-horse-battery"


def signup(client, email=VALID_EMAIL, password=VALID_PASSWORD):
    return client.post("/signup", json={"email": email, "password": password})


def stored_user(db, email=VALID_EMAIL):
    # Forget cached objects so we always read what's really in Postgres right now.
    db.expire_all()
    return db.scalar(select(User).where(User.email == email))


def user_count(db):
    return db.scalar(select(func.count()).select_from(User))


# --- /health ------------------------------------------------------------------


def test_health(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "Auth Service"}


# --- /signup: success ---------------------------------------------------------


def test_signup_creates_user(client, db):
    response = signup(client)

    assert response.status_code == 201
    assert response.json() == {"email": VALID_EMAIL}
    assert stored_user(db) is not None


def test_signup_response_does_not_leak_password(client):
    body = signup(client).json()

    assert "password" not in body
    assert "password_hash" not in body
    assert VALID_PASSWORD not in str(body)


def test_signup_stores_argon2_hash_not_plaintext(client, db):
    signup(client)
    stored = stored_user(db).password_hash

    assert stored != VALID_PASSWORD
    assert stored.startswith("$argon2id$")
    assert pswd_hasher.verify(stored, VALID_PASSWORD)


def test_signup_normalizes_email_to_lowercase(client, db):
    response = signup(client, email="Alice@Example.COM")

    assert response.status_code == 201
    assert response.json() == {"email": VALID_EMAIL}
    assert db.scalars(select(User.email)).all() == [VALID_EMAIL]


def test_signup_sets_uuid7_id_and_timezone_aware_timestamp(client, db):
    signup(client)
    user = stored_user(db)

    assert user.id.version == 7
    assert user.created_at.tzinfo is not None


# --- /signup: duplicates ------------------------------------------------------


def test_signup_duplicate_email_returns_409(client):
    signup(client)
    response = signup(client)

    assert response.status_code == 409
    assert response.json() == {"detail": "An account with this email already exists."}


def test_signup_duplicate_check_is_case_insensitive(client, db):
    signup(client, email=VALID_EMAIL)
    response = signup(client, email="ALICE@example.com")

    assert response.status_code == 409
    assert user_count(db) == 1


def test_signup_duplicate_does_not_overwrite_existing_password(client, db):
    signup(client, password=VALID_PASSWORD)
    original_hash = stored_user(db).password_hash

    signup(client, password="a-different-password")

    assert stored_user(db).password_hash == original_hash


# --- /signup: validation ------------------------------------------------------


@pytest.mark.parametrize("password", ["a" * 12, "a" * 128])
def test_signup_accepts_password_length_boundaries(client, password):
    assert signup(client, password=password).status_code == 201


@pytest.mark.parametrize("password", ["", "a" * 11, "a" * 129])
def test_signup_rejects_password_outside_length_limits(client, db, password):
    response = signup(client, password=password)

    assert response.status_code == 422
    assert user_count(db) == 0


@pytest.mark.parametrize(
    "email",
    ["not-an-email", "missing-at.example.com", "alice@", "@example.com", ""],
)
def test_signup_rejects_invalid_email(client, db, email):
    response = signup(client, email=email)

    assert response.status_code == 422
    assert user_count(db) == 0


@pytest.mark.parametrize(
    "payload",
    [{}, {"email": VALID_EMAIL}, {"password": VALID_PASSWORD}],
)
def test_signup_rejects_missing_fields(client, db, payload):
    response = client.post("/signup", json=payload)

    assert response.status_code == 422
    assert user_count(db) == 0


# --- /login -------------------------------------------------------------------


def login(client, email=VALID_EMAIL, password=VALID_PASSWORD):
    return client.post("/login", json={"email": email, "password": password})


def test_login_succeeds_with_correct_credentials(client):
    signup(client)

    assert login(client).status_code == 200


def test_login_returns_valid_access_token(client, db, jwt_public_key):
    signup(client)

    body = login(client).json()

    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 900
    claims = jwt.decode(
        body["access_token"],
        jwt_public_key,
        algorithms=["RS256"],
        audience="devops-ai",
        issuer="devops-ai-auth",
    )
    assert claims["sub"] == str(stored_user(db).id)
    assert claims["exp"] - claims["iat"] == 900


def test_login_email_is_case_insensitive(client):
    signup(client)

    assert login(client, email="ALICE@Example.com").status_code == 200


def test_login_wrong_password_returns_401(client):
    signup(client)
    response = login(client, password="wrong-password-123")

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_login_unknown_email_and_wrong_password_look_identical(client):
    signup(client)
    unknown = login(client, email="nobody@example.com")
    wrong = login(client, password="wrong-password-123")

    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()


def me(client, token):
    return client.get("/me", headers={"Authorization": f"Bearer {token}"})


def make_token(user_id, signing_key=None, **overrides):
    # A valid token by default; each test changes exactly ONE thing via overrides.
    # An override of None removes that claim entirely.
    now = datetime.now(UTC)
    claims = {
        "sub": user_id,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    claims.update(overrides)
    claims = {key: value for key, value in claims.items() if value is not None}
    return jwt.encode(claims, signing_key or get_jwt_private_key(), algorithm=ALGORITHM)


def assert_unauthorized(response):
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json() == {"detail": "Invalid or expired token."}


def test_me_returns_current_user(client):
    signup(client)
    token = login(client).json()["access_token"]

    response = me(client, token)

    assert response.status_code == 200
    assert response.json() == {"email": VALID_EMAIL}


def test_me_accepts_valid_handmade_token(client, db):
    signup(client)

    assert me(client, make_token(str(stored_user(db).id))).status_code == 200


def test_me_without_token_returns_401(client):
    assert_unauthorized(client.get("/me"))


def test_me_with_wrong_auth_scheme_returns_401(client):
    signup(client)
    token = login(client).json()["access_token"]

    assert_unauthorized(client.get("/me", headers={"Authorization": f"Basic {token}"}))


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"exp": datetime.now(UTC) - timedelta(minutes=1)}, id="expired"),
        pytest.param({"aud": "some-other-app"}, id="wrong-audience"),
        pytest.param({"iss": "someone-else"}, id="wrong-issuer"),
        pytest.param({"exp": None}, id="missing-exp"),
        pytest.param({"sub": "not-a-uuid"}, id="sub-not-a-uuid"),
    ],
)
def test_me_rejects_token_with_bad_claims(client, db, overrides):
    signup(client)
    token = make_token(str(stored_user(db).id), **overrides)

    assert_unauthorized(me(client, token))


def test_me_rejects_garbage_token(client):
    assert_unauthorized(me(client, "not-a-real-token"))


def test_me_rejects_tampered_token(client, db):
    # Stick another user's payload onto a genuine signature.
    signup(client)
    header, _, signature = make_token(str(stored_user(db).id)).split(".")
    _, other_payload, _ = make_token(str(uuid.uuid7())).split(".")

    assert_unauthorized(me(client, f"{header}.{other_payload}.{signature}"))


def test_me_rejects_token_signed_with_another_key(client, db):
    # An attacker's own key: every claim is right, the signature is not ours.
    signup(client)
    attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = make_token(str(stored_user(db).id), signing_key=attacker_key)

    assert_unauthorized(me(client, token))


def test_me_rejects_token_of_deleted_user(client, db):
    signup(client)
    token = login(client).json()["access_token"]

    db.delete(stored_user(db))
    db.commit()

    assert_unauthorized(me(client, token))
