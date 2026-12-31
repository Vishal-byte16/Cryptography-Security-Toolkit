
import hmac
import hashlib
import secrets


def generate_secret_key():
    """Generate a cryptographically secure secret key."""
    return secrets.token_bytes(32)


def generate_hmac(message, secret_key):
    """Generate an HMAC-SHA256 authentication code."""
    message_bytes = message.encode("utf-8")

    authentication_code = hmac.new(
        secret_key,
        message_bytes,
        hashlib.sha256
    ).hexdigest()

    return authentication_code


def verify_hmac(message, received_hmac, secret_key):
    """Verify the authenticity and integrity of a message."""
    expected_hmac = generate_hmac(message, secret_key)

    return hmac.compare_digest(expected_hmac, received_hmac)


if __name__ == "__main__":

    print("=" * 55)
    print("       HMAC-SHA256 AUTHENTICATION TOOLKIT")
    print("=" * 55)

    # Generate secret key
    secret_key = generate_secret_key()

    print("\nSecret Key Generated Successfully!")
    print("Secret Key:", secret_key.hex())

    # Original message
    message = "This is my secure HMAC authentication project."

    print("\nOriginal Message:")
    print(message)

    # Generate HMAC
    authentication_code = generate_hmac(message, secret_key)

    print("\nHMAC-SHA256 Generated Successfully!")
    print("Authentication Code:")
    print(authentication_code)

    # Verify original message
    print("\nVerifying Original Message...")

    if verify_hmac(message, authentication_code, secret_key):
        print("SUCCESS: Message authentication verified!")
    else:
        print("FAILURE: Message authentication failed!")

    # Test modified message
    print("\nTesting Modified Message...")

    modified_message = message + " MODIFIED"

    if verify_hmac(modified_message, authentication_code, secret_key):
        print("WARNING: Modified message accepted!")
    else:
        print("SUCCESS: Modified message rejected!")

    print("\n" + "=" * 55)
    print("       HMAC AUTHENTICATION TEST COMPLETED")
    print("=" * 55)
