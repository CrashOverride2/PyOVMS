"""
Password lines must be readable by Mosquitto: 2.0 accepts only a 12-byte salt in `$7$`
lines, 2.1 refuses to start on other lengths. FlashMQ takes any length.
"""

import base64
import hashlib

from app.services.mqtt_auth_manager import MosquittoAuthManager


def test_hash_is_a_mosquitto_readable_pbkdf2_line(tmp_path):
    manager = MosquittoAuthManager(passwd_path=str(tmp_path / "p"), acl_path=str(tmp_path / "a"))
    line = manager._hash_mosquitto_password("vehicle-password")

    empty, kind, iterations, salt_b64, hash_b64 = line.split("$")
    salt = base64.b64decode(salt_b64)
    assert (empty, kind) == ("", "7")
    assert len(salt) == 12
    # The password verifies the way a broker checks it.
    expected = hashlib.pbkdf2_hmac("sha512", b"vehicle-password", salt, int(iterations), dklen=64)
    assert base64.b64decode(hash_b64) == expected
