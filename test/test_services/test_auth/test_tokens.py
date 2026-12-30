import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from services.auth.tokens import check_jwt_keys, get_jwt_private_key, get_jwt_public_key


@pytest.fixture
def reset_key_cache():
    # The key loaders use @lru_cache. Clear before and after, so the broken path
    # a test sets is really loaded, and can't leak into the tests that run next.
    get_jwt_private_key.cache_clear()
    get_jwt_public_key.cache_clear()
    yield
    get_jwt_private_key.cache_clear()
    get_jwt_public_key.cache_clear()


def test_check_jwt_keys_passes_with_matching_pair(reset_key_cache):
    # Uses the throwaway pair from conftest.py; must not raise.
    check_jwt_keys()


def test_check_jwt_keys_fails_when_key_file_is_missing(monkeypatch, tmp_path, reset_key_cache):
    monkeypatch.setenv("JWT_PRIVATE_KEY_PATH", str(tmp_path / "missing.pem"))

    with pytest.raises(RuntimeError, match="misconfigured"):
        check_jwt_keys()


def test_check_jwt_keys_fails_when_public_key_is_from_another_pair(
    monkeypatch, tmp_path, reset_key_cache
):
    other_public_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    other_public_path = tmp_path / "other_public.pem"
    other_public_path.write_bytes(
        other_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    monkeypatch.setenv("JWT_PUBLIC_KEY_PATH", str(other_public_path))

    with pytest.raises(RuntimeError, match="misconfigured"):
        check_jwt_keys()


def test_check_jwt_keys_fails_when_env_var_is_not_set(monkeypatch, reset_key_cache):
    monkeypatch.delenv("JWT_PRIVATE_KEY_PATH")

    with pytest.raises(RuntimeError, match="not set"):
        check_jwt_keys()
