
# Security Best Practices

## 1. Introduction

Security best practices help protect applications, systems and sensitive information from cyber threats.

This Cryptography Security Toolkit demonstrates important security techniques for protecting passwords, messages and cryptographic keys.

## 2. Password Security

- Never store passwords in plain text.
- Use bcrypt for secure password hashing.
- Use a unique salt for every password.
- Configure an appropriate bcrypt work factor.
- Never share passwords with unauthorized users.
- Avoid using weak or commonly used passwords.

## 3. Data Encryption

- Use AES-256-GCM for authenticated encryption.
- Generate a unique random nonce for every encryption under the same key.
- Never reuse a nonce with the same AES-GCM key.
- Protect encryption keys from unauthorized access.
- Verify authentication tags during decryption.

## 4. Digital Signatures

- Use RSA-2048 or stronger keys according to current security requirements.
- Protect private keys using encryption and strong passwords.
- Keep public and private keys separate.
- Verify digital signatures before trusting signed data.
- Never expose private keys publicly.

## 5. Message Authentication

- Use HMAC-SHA256 to verify message integrity and authenticity.
- Protect HMAC secret keys.
- Use constant-time comparison when verifying authentication codes.
- Reject messages with invalid authentication codes.
- Never share secret keys through insecure channels.

## 6. Secure Coding Practices

- Validate user inputs.
- Handle cryptographic errors safely.
- Avoid hardcoding passwords and secret keys.
- Keep software dependencies updated.
- Do not expose sensitive information in application logs.
- Use secure random number generators.

## 7. GitHub Security

- Never upload private keys or passwords.
- Use a .gitignore file to exclude sensitive files.
- Do not commit .env files containing secrets.
- Review files before pushing code to GitHub.
- If a secret is exposed, revoke or rotate it immediately.

## 8. General Recommendations

- Follow the principle of least privilege.
- Use multi-factor authentication where possible.
- Keep operating systems and applications updated.
- Maintain secure backups.
- Perform regular security testing.

## 9. Conclusion

Following security best practices helps reduce security risks and protects sensitive information.

This project demonstrates practical cryptographic security techniques using AES-256-GCM, RSA digital signatures, bcrypt and HMAC-SHA256.
