"""A TOTP_ENCRYPTION_KEY in plain base64 keeps working: cryptography 51 refuses `+` and
`/` in a Fernet key, and stored secrets must stay readable under the same key.
"""
import base64

import pytest
from cryptography.fernet import Fernet

from app.config import Settings

RAW = b"\xfb\xff" * 16
PLAIN = base64.b64encode(RAW).decode()
URLSAFE = base64.urlsafe_b64encode(RAW).decode()


@pytest.mark.parametrize("name", ["TOTP_ENCRYPTION_KEY", "TOTP_ENCRYPTION_KEY_V2"])
def test_a_plain_base64_key_is_the_same_key(name):
    assert "+" in PLAIN and "/" in PLAIN
    stored = Fernet(URLSAFE).encrypt(b"secret")

    value = getattr(Settings(**{name: PLAIN}), name)

    assert value == URLSAFE
    assert Fernet(value).decrypt(stored) == b"secret"


def test_a_urlsafe_key_and_an_absent_one_are_left_alone():
    settings = Settings(TOTP_ENCRYPTION_KEY=URLSAFE, TOTP_ENCRYPTION_KEY_V2=None)

    assert settings.TOTP_ENCRYPTION_KEY == URLSAFE
    assert settings.TOTP_ENCRYPTION_KEY_V2 is None
