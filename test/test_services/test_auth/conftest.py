import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from dotenv import load_dotenv
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from services.auth.db import Base, get_db
from services.auth.main import app
from services.auth.tokens import get_jwt_private_key, get_jwt_public_key

load_dotenv()


@pytest.fixture(scope="session", autouse=True)
def jwt_public_key(tmp_path_factory):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    key_dir = tmp_path_factory.mktemp("jwt")
    private_path = key_dir / "private.pem"
    public_path = key_dir / "public.pem"
    private_path.write_bytes(private_pem)
    public_path.write_bytes(public_pem)

    patcher = pytest.MonkeyPatch()
    patcher.setenv("JWT_PRIVATE_KEY_PATH", str(private_path))
    patcher.setenv("JWT_PUBLIC_KEY_PATH", str(public_path))
    get_jwt_private_key.cache_clear()
    get_jwt_public_key.cache_clear()
    yield public_pem.decode()
    patcher.undo()
    get_jwt_private_key.cache_clear()
    get_jwt_public_key.cache_clear()


@pytest.fixture(scope="session")
def engine():
    test_db_url = os.environ.get("TEST_DATABASE_URL")
    if not test_db_url:
        pytest.exit(
            "TEST_DATABASE_URL is not set. Please set it in your .env file or in the CI workflow."
        )

    if not (make_url(test_db_url).database or "").endswith("_test"):
        pytest.exit(
            "TEST_DATABASE_URL must point to a test database (e.g., auth_test) "
            "to prevent data loss."
        )

    engine = create_engine(test_db_url, pool_pre_ping=True)
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def db(engine):
    with engine.begin() as connection:
        connection.execute(text("TRUNCATE TABLE users"))
    with Session(engine) as session:
        yield session


@pytest.fixture
def client(engine, db):
    def override_get_db():
        with Session(engine) as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()
