
import os
from pathlib import Path
from getpass import getpass

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature


# ==========================================
# RSA-2048 KEY GENERATION
# ==========================================

KEY_DIR = Path("keys")
PRIVATE_KEY_PATH = KEY_DIR / "private_key.pem"
PUBLIC_KEY_PATH = KEY_DIR / "public_key.pem"


def generate_keys(password):
    """Generate and save RSA-2048 public/private key pair."""

    KEY_DIR.mkdir(exist_ok=True)

    # Generate RSA private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    # Get corresponding public key
    public_key = private_key.public_key()

    # Serialize private key with password protection
    encrypted_private_key = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password)
    )

    # Serialize public key
    public_key_data = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Save key files
    PRIVATE_KEY_PATH.write_bytes(encrypted_private_key)
    PUBLIC_KEY_PATH.write_bytes(public_key_data)

    print("\nRSA-2048 key pair generated successfully!")


# ==========================================
# LOAD RSA KEYS
# ==========================================

def load_private_key(password):
    """Load password-protected private key."""

    private_key_data = PRIVATE_KEY_PATH.read_bytes()

    return serialization.load_pem_private_key(
        private_key_data,
        password=password
    )


def load_public_key():
    """Load public key."""

    public_key_data = PUBLIC_KEY_PATH.read_bytes()

    return serialization.load_pem_public_key(public_key_data)


# ==========================================
# DIGITAL SIGNATURE GENERATION
# ==========================================

def sign_message(message, private_key):
    """Sign a message using RSA-PSS and SHA-256."""

    signature = private_key.sign(
        message.encode("utf-8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return signature


# ==========================================
# DIGITAL SIGNATURE VERIFICATION
# ==========================================

def verify_signature(message, signature, public_key):
    """Verify an RSA digital signature."""

    try:
        public_key.verify(
            signature,
            message.encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        return True

    except InvalidSignature:
        return False


# ==========================================
# MAIN PROGRAM
# ==========================================

if __name__ == "__main__":

    print("=" * 55)
    print("       RSA-2048 DIGITAL SIGNATURE TOOLKIT")
    print("=" * 55)

    # Ask for a private-key protection password
    password = getpass("Enter a strong private key password: ").encode("utf-8")

    if len(password) < 12:
        raise ValueError("Use a password of at least 12 characters.")

    # Generate keys if they do not already exist
    if PRIVATE_KEY_PATH.exists() or PUBLIC_KEY_PATH.exists():

        if not (PRIVATE_KEY_PATH.exists() and PUBLIC_KEY_PATH.exists()):
            raise FileNotFoundError(
                "Only one key file exists. Restore the matching key pair "
                "or move the incomplete files before generating new keys."
            )

        print("\nExisting RSA key pair found.")

    else:
        generate_keys(password)

    # Load keys
    private_key = load_private_key(password)
    public_key = load_public_key()

    print("\nRSA keys loaded successfully!")

    # Original message
    message = "This is my RSA digital signature security project."

    print("\nOriginal Message:")
    print(message)

    # Generate signature
    signature = sign_message(message, private_key)

    print("\nDigital Signature Generated Successfully!")
    print("Signature (hex):")
    print(signature.hex())

    # Verify original message
    print("\nVerifying Original Message...")

    if verify_signature(message, signature, public_key):
        print("SUCCESS: Digital signature is valid!")
    else:
        print("FAILURE: Digital signature is invalid!")

    # Test message tampering
    print("\nTesting Message Integrity...")

    tampered_message = message + " MODIFIED"

    if verify_signature(tampered_message, signature, public_key):
        print("WARNING: Modified message was accepted!")
    else:
        print("SUCCESS: Modified message rejected!")
        print("Digital signature verification failed.")

    print("\n" + "=" * 55)
    print("       RSA DIGITAL SIGNATURE TEST COMPLETED")
    print("=" * 55)
