import pytest

from src.registration import validate_password


@pytest.mark.parametrize("password", [
    "",
    "hello",
    "short",
    "securepassword",
    "SECUREPASSWORD",
    "SecurePassword",
    "SecurePassword123",
    "securepassword123!",
    "SECUREPASSWORD123!"
])
def test_weak_password(password):
    valid, message = validate_password(password)
    assert valid is False


@pytest.mark.parametrize("password", [
    "SecureDrop@2026",
    "StrongPassword123!",
    "MySecurePass#456"
])
def test_strong_password(password):
    valid, message = validate_password(password)
    assert valid is True