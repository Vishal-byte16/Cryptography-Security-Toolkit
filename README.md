
# Cryptography, Key Management & Secure Authentication Toolkit

A Python-based cybersecurity project demonstrating modern cryptographic techniques for secure data encryption, digital signatures, password protection and message authentication.

## Features

### 1. AES-256-GCM Encryption
- Symmetric encryption using AES-256.
- Authenticated encryption with GCM mode.
- Random 96-bit nonce generation.
- Detects unauthorized ciphertext modifications.

### 2. RSA-2048 Digital Signatures
- RSA public and private key generation.
- RSA-PSS digital signatures.
- SHA-256 hashing.
- Encrypted private key storage.
- Signature verification and tampering detection.

### 3. bcrypt Password Security
- Secure password hashing.
- Unique salt generation.
- Configurable work factor (12 rounds).
- Password verification without storing plaintext passwords.

### 4. HMAC-SHA256 Authentication
- Secure 256-bit secret key generation.
- HMAC-SHA256 authentication codes.
- Message integrity verification.
- Constant-time authentication code comparison.

## Technologies Used

- Python
- Cryptography
- bcrypt
- pytest
- HMAC
- SHA-256
- RSA
- AES-GCM

## Project Structure

```text
Cryptography-Security-Toolkit/
│
├── aes_encryption.py
├── rsa_signatures.py
├── password_security.py
├── hmac_authentication.py
│
├── keys/
│   └── .gitkeep
│
├── documentation/
│   ├── key_management.md
│   └── security_best_practices.md
│
├── tests/
│   └── test_crypto.py
│
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/Cryptography-Security-Toolkit.git
cd Cryptography-Security-Toolkit
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

## Usage

Run each module separately:

```bash
python aes_encryption.py
python rsa_signatures.py
python password_security.py
python hmac_authentication.py
```

## Automated Testing

Run the test suite:

```bash
python -m pytest tests/test_crypto.py -v
```

The project includes eight automated tests covering:

- AES encryption and decryption.
- AES tampering detection.
- RSA signature verification.
- RSA modified-message rejection.
- bcrypt password hashing.
- bcrypt incorrect-password rejection.
- HMAC verification.
- HMAC modified-message rejection.

## Security Considerations

- Never expose private keys or secret keys.
- Do not upload sensitive key files to GitHub.
- Use unique AES-GCM nonces for each encryption under the same key.
- Store passwords as secure hashes, not plaintext.
- Protect private keys with strong passwords.
- Rotate compromised keys immediately.

## Documentation

Additional security documentation is available in the `documentation/` directory:

- [Key Management Policy](documentation/key_management.md)
- [Security Best Practices](documentation/security_best_practices.md)

## Disclaimer

This project is developed for educational and cybersecurity learning purposes. It demonstrates cryptographic concepts and is not intended to replace a professionally audited production security system.

## Author

**Vishal Nachare**

GitHub: [Vishal-byte16](https://github.com/Vishal-byte16)
