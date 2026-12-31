
import pytest
import bcrypt

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa

from aes_encryption import (
    generate_key,
    encrypt_message,
    decrypt_message
)

from rsa_signatures import (
    sign_message,
    verify_signature
)

from password_security import (
    hash_password,
    verify_password
)

from hmac_authentication import (
    generate_secret_key,
    generate_hmac,
    verify_hmac
)


# ==========================================
# AES-256-GCM TESTS
# ==========================================

def test_aes_encryption_decryption():
    key = generate_key()
    message = "Testing AES encryption"

    nonce, ciphertext = encrypt_message(message, key)
    decrypted = decrypt_message(nonce, ciphertext, key)

    assert decrypted == message


def test_aes_detects_tampering():
    key = generate_key()
    message = "Testing message integrity"

    nonce, ciphertext = encrypt_message(message, key)

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt_message(nonce, bytes(tampered), key)


# ==========================================
# RSA DIGITAL SIGNATURE TESTS
# ==========================================

@pytest.fixture
def rsa_key_pair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    return private_key, private_key.public_key()


def test_rsa_signature_verification(rsa_key_pair):
    private_key, public_key = rsa_key_pair
    message = "Testing RSA digital signatures"

    signature = sign_message(message, private_key)

    assert verify_signature(message, signature, public_key) is True


def test_rsa_rejects_modified_message(rsa_key_pair):
    private_key, public_key = rsa_key_pair
    message = "Original message"

    signature = sign_message(message, private_key)

    modified_message = "Modified message"

    assert verify_signature(
        modified_message,
        signature,
        public_key
    ) is False


# ==========================================
# BCRYPT PASSWORD SECURITY TESTS
# ==========================================

def test_bcrypt_password_hashing():
    password = "StrongPassword123!"

    stored_hash = hash_password(password)

    assert bcrypt.checkpw(
        password.encode("utf-8"),
        stored_hash
    )


def test_bcrypt_rejects_wrong_password():
    password = "StrongPassword123!"
    wrong_password = "WrongPassword123!"

    stored_hash = hash_password(password)

    assert verify_password(wrong_password, stored_hash) is False


# ==========================================
# HMAC-SHA256 AUTHENTICATION TESTS
# ==========================================

def test_hmac_verification():
    secret_key = generate_secret_key()
    message = "Testing HMAC authentication"

    authentication_code = generate_hmac(message, secret_key)

    assert verify_hmac(
        message,
        authentication_code,
        secret_key
    ) is True


def test_hmac_rejects_modified_message():
    secret_key = generate_secret_key()
    message = "Original HMAC message"

    authentication_code = generate_hmac(message, secret_key)

    modified_message = "Modified HMAC message"

    assert verify_hmac(
        modified_message,
        authentication_code,
        secret_key
    ) is False
