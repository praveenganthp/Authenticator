# Security Policy

## Project Status & Supported Versions

SecureAuth is currently in **Phase 1 (Architecture & Security Design)** — no production binaries or hosted backend services have been released yet.

| Version / Stage | Supported for Security Fixes |
| :--- | :---: |
| `main` (Architecture & Specifications) | :white_check_mark: Yes |
| Released builds | None yet |

Once implementation begins (Phase 2+), this table will be updated to list actively supported release branches.

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities, design flaws with active exploit potential, or sensitive cryptographic findings through public GitHub issues, discussions, or pull requests.

Instead, report vulnerabilities privately via **GitHub Private Vulnerability Reporting**:

1. Open the repository's **Security** tab on GitHub: `https://github.com/praveenganthp/Authenticator/security`
2. Click **"Report a vulnerability"** to open a private security advisory directly with the maintainer.

If private vulnerability reporting is unavailable in your view, open a brief public issue titled **"Security contact request"** containing **no** vulnerability details, exploit steps, or sensitive data, and the maintainer will follow up with a private reporting channel.

### What to Include in Your Report

- Affected document, component, protocol, or file path
- Clear description of the vulnerability or architectural flaw
- Potential security impact and realistic attack preconditions
- Proof of concept, reproduction steps, or suggested remediation (if available)
- Whether you wish to be credited in the security advisory once resolved

---

## Response Targets

These are best-effort targets for an open-source project:

| Milestone | Target Window |
| :--- | :--- |
| Initial acknowledgement | Within 3 business days |
| Triage & severity assessment | Within 7 business days |
| Remediation plan / advisory update | Within 14 business days (sooner for critical issues) |
| Coordinated public disclosure | After fix or documented mitigation is available |

---

## Safe Harbor

We support good-faith security research. If you act in good faith to identify and report security issues in SecureAuth documentation or code:

- Do not access, modify, or exfiltrate other users' data.
- Do not disrupt availability (e.g., DDoS, spam, automated destructive testing).
- Give the maintainer reasonable time to investigate and remediate before public disclosure.
- Do not violate applicable laws or breach third-party systems.

---

## Security Architecture & Honest Disclosures

- **Core Security Specifications:**
  - [Threat Model](docs/THREAT_MODEL.md)
  - [Cryptography Design](docs/CRYPTOGRAPHY_DESIGN.md)
  - [Compliance Matrix](docs/COMPLIANCE_MATRIX.md)
- **Zero Custom Cryptography:** SecureAuth relies exclusively on established standards (RFC 4226, RFC 6238, RFC 4648, RFC 5869, RFC 9106, NIST SP 800-38D, FIPS 186-5, W3C WebAuthn / FIDO2 / CXP / CXF).
- **Zero Third-Party TOTP Secret Transmission:** Ordinary `otpauth://` secrets are strictly local-only and never transmitted to SecureAuth servers in plaintext.
- **No Unsubstantiated Certification Claims:** SecureAuth currently holds **no** third-party certifications (FIPS 140-3, FIDO Alliance, Common Criteria ISO/IEC 15408, or ISO/IEC 27001). See [docs/COMPLIANCE_MATRIX.md](docs/COMPLIANCE_MATRIX.md) for applicability and verification criteria.
- **Phishing-Resistance Honesty:** Standard TOTP/HOTP codes are **not** phishing-resistant (capped at AAL2 under NIST SP 800-63B-4).

---

## Out of Scope

- Vulnerabilities inside third-party services (e.g., Google, Microsoft, GitHub, AWS) that merely interoperate with standard `otpauth://` URIs.
- Findings requiring physical possession of an already-unlocked device with full OS root/jailbreak where no SecureAuth-specific boundary bypass exists (note residual risks documented in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).
- Automated scanner noise lacking demonstrated security impact or specification contradiction.
