# Security Policy & Cryptographic Threat Model

## Reporting a Vulnerability

Please report suspected cryptographic, enclave-attestation, SSRF, or wire-verification vulnerabilities privately via **[GitHub Private Vulnerability Reporting](https://github.com/k-luecke/paxiom-static/security/advisories/new)** or by emailing **security@paxiom.org** (`kyle@paxiom.org`). We acknowledge reports within 24 hours and publish coordinated GitHub Security Advisories (`GHSA`) after remediation.

## Scope & Cryptographic Invariants

1. **Receipt & Attestation Verification (`@paxiom/receipts` & `paxiom-receipts`):**
   - Deterministic RFC 8785 JCS (`jcs-sha256`) and raw-byte (`raw-sha256`) payload hashing.
   - Strict RFC 8032 Ed25519 signature verification (`S < L` scalar malleability rejection and canonical base64 padding checks).
   - Pre-sign `18`-decimal (`10^16`) Base USDC quote-bomb blocking (`decimal_scale_bomb`).
2. **Hardware `AMD SEV-SNP` Enclave Verification (`@paxiom/x402-guard`, `paxiom-x402-guard`, & `packages/sev-enclave-guest`):**
   - Offline verification of the `1,184`-byte `AMD SEV-SNP` `ATTESTATION_REPORT` (`ECDSA-P384-SHA384`) and X.509 certificate chain (`ARK -> ASK -> VLEK/VCEK`) against pinned AMD Root Key SHA-256 fingerprints (`Milan` and `Genoa`).
   - Mandatory enforcement of `VMPL0` (`vmpl === 0`), disabled guest debug (`(policy >> 19n) & 1n === 0n`), and `SHA-512` `REPORT_DATA` binding over the ephemeral RAM-only `X25519` public key, `Sigstore Rekor`-attested `guestCodeSha256`, and `zero-ssh-zero-ssm-imds-v2` operator lockout state.
3. **Explicit Epistemic & Non-Custodial Claim Boundary (`paxiom.claim-boundary.v1`):**
   - Receipts, ratings, and silicon attestations certify cryptographic wire parameters, payload digests, and historical telemetry observations only (`merchantOrSolvencyWarranty: false`, `paxiomBalanceSheetLiabilityUsd: 0`).
