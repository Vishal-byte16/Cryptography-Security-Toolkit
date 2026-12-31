
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


# ==========================================
# AES-256-GCM ENCRYPTION AND DECRYPTION
# ==========================================

def generate_key():
    """Generate a secure 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_message(message, key):
    """
    Encrypt a message using AES-256-GCM.

    Returns:
        nonce: Random 96-bit nonce
        ciphertext: Encrypted data with authentication tag
    """

    aes = AESGCM(key)

    # Generate a fresh random 12-byte nonce
    nonce = os.urandom(12)

    # Convert message into bytes
    plaintext = message.encode("utf-8")

    # Optional additional authenticated data
    aad = None

    # Encrypt the message
    ciphertext = aes.encrypt(nonce, plaintext, aad)

    return nonce, ciphertext


def decrypt_message(nonce, ciphertext, key):
    """
    Decrypt and authenticate encrypted data.
    Raises InvalidTag if authentication fails.
    """

    aes = AESGCM(key)

    aad = None

    # Decrypt and verify authentication
    plaintext = aes.decrypt(nonce, ciphertext, aad)

    return plaintext.decode("utf-8")


# ==========================================
# MAIN PROGRAM
# ==========================================

if __name__ == "__main__":

    print("=" * 50)
    print("       AES-256-GCM SECURITY TOOLKIT")
    print("=" * 50)

    # Generate encryption key
    key = generate_key()

    # Original message
    message = "Hello! This is my secure cryptography project."

    print("\nOriginal Message:")
    print(message)

    # Encryption
    nonce, ciphertext = encrypt_message(message, key)

    print("\nEncryption Successful!")
    print("Random Nonce:", nonce.hex())
    print("Ciphertext + Authentication Tag:", ciphertext.hex())

    # Decryption
    decrypted_message = decrypt_message(nonce, ciphertext, key)

    print("\nDecryption Successful!")
    print("Decrypted Message:", decrypted_message)

    # Verify the result
    if message == decrypted_message:
        print("\nSUCCESS: Original message recovered!")
    else:
        print("\nFAILURE: Message mismatch!")

    # Test tampering detection
    print("\nTesting Data Integrity...")

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1

    try:
        decrypt_message(nonce, bytes(tampered), key)
        print("WARNING: Tampering was not detected!")

    except InvalidTag:
        print("SUCCESS: Tampering detected!")
        print("Authentication verification failed.")

    print("\n" + "=" * 50)
    print("          AES TEST COMPLETED")
    print("=" * 50)
