# QuantumVault Security Position

## What this project can implement

QuantumVault can implement security controls intended to provide strong protection for local encrypted files:

- ML-KEM-768 for post-quantum key encapsulation.
- AES-256-GCM for authenticated file encryption.
- HKDF-SHA-256 with a fixed, documented context.
- Fresh per-file data-encryption keys.
- Fresh, separate nonces for DEK wrapping and file encryption.
- Authenticated versioned metadata.
- Strict algorithm allowlisting and package validation.
- Fail-closed decryption with no partial plaintext release.
- Dependency pinning, tests, fuzzing, code review, and reproducible evaluation.

These controls are now the target for the Workstream 1 implementation.

## Claims we do not make

The project must not describe itself as:

- **Quantum-proof:** no cryptographic design can promise protection against every future attack. The accurate term is *post-quantum cryptography based on currently standardized algorithms and assumptions*.
- **Unbreakable:** all systems have assumptions, implementation risks, and operational limits.
- **FIPS validated:** FIPS validation applies to specific cryptographic modules and configurations through an external validation process. Using an algorithm named in a FIPS standard does not make this project FIPS validated.
- **Production secure:** production readiness requires independent review, operational controls, supported platforms, incident response, key recovery, secure deployment, and testing beyond this internship prototype.

## Evidence-based language for the final report

Use wording such as:

> QuantumVault is an internship prototype that combines ML-KEM-768, HKDF-SHA-256, and AES-256-GCM in a hybrid local-file encryption design. The implementation was evaluated with functional, tamper-detection, malformed-input, and performance tests. It is not a formally validated or independently audited production cryptographic module.

## Security boundary

The design protects encrypted files when the attacker does not have the unlocked private key or control of the running endpoint. It does not protect plaintext while the application is using it from malware, keyloggers, memory inspection, a compromised operating system, or a user who intentionally shares the key.

## Release gate for the prototype

Before demonstration, the team should have:

- [x] A reviewed protocol decision.
- [x] A pinned dependency list and reproducible setup.
- [x] Passing unit, integration, negative, and tamper tests.
- [x] No secrets in source, fixtures, logs, or exceptions.
- [x] A threat model and documented limitations.
- [x] A dependency/security scan.
- [x] A clean-machine demonstration.
- [ ] A final report that distinguishes tested evidence from assumptions.

- ML-KEM-768 for post-quantum key encapsulation.
- AES-256-GCM for authenticated file encryption.
- HKDF-SHA-256 with a fixed, documented context.
- Fresh per-file data-encryption keys.
- Fresh, separate nonces for DEK wrapping and file encryption.
- Authenticated versioned metadata.
- Strict algorithm allowlisting and package validation.
- Fail-closed decryption with no partial plaintext release.
- Dependency pinning, tests, fuzzing, code review, and reproducible evaluation.
