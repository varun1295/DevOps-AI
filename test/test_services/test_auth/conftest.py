import os

import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from services.auth.db import Base, get_db
from services.auth.main import app

load_dotenv()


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
