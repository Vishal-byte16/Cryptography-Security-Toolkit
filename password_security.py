
import bcrypt
from getpass import getpass


def hash_password(password):
    """Generate a secure bcrypt password hash."""
    password_bytes = password.encode("utf-8")

    salt = bcrypt.gensalt(rounds=12)
    hashed_password = bcrypt.hashpw(password_bytes, salt)

    return hashed_password


def verify_password(password, stored_hash):
    """Verify a password against its stored bcrypt hash."""
    password_bytes = password.encode("utf-8")

    return bcrypt.checkpw(password_bytes, stored_hash)


if __name__ == "__main__":

    print("=" * 55)
    print("       BCRYPT PASSWORD SECURITY TOOLKIT")
    print("=" * 55)

    # Get password securely without displaying it
    password = getpass("\nEnter a password to hash: ")

    if not password:
        raise ValueError("Password cannot be empty.")

    # Generate password hash
    stored_hash = hash_password(password)

    print("\nPassword Hash Generated Successfully!")
    print("Stored Hash:")
    print(stored_hash.decode("utf-8"))

    # Verify correct password
    print("\nTesting Correct Password...")

    if verify_password(password, stored_hash):
        print("SUCCESS: Correct password verified!")
    else:
        print("FAILURE: Password verification failed!")

    # Test incorrect password
    print("\nTesting Incorrect Password...")

    wrong_password = password + "123"

    if verify_password(wrong_password, stored_hash):
        print("WARNING: Incorrect password accepted!")
    else:
        print("SUCCESS: Incorrect password rejected!")

    print("\n" + "=" * 55)
    print("       BCRYPT PASSWORD TEST COMPLETED")
    print("=" * 55)

