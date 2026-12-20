# Security Policy & Cryptographic Threat Model

## Reporting a Vulnerability

Please report suspected cryptographic, enclave-attestation, SSRF, or wire-verification vulnerabilities privately via **[GitHub Private Vulnerability Reporting](https://github.com/k-luecke/paxiom-static/security/advisories/new)** or by emailing **security@paxiom.org** (`kyle@paxiom.org`). We acknowledge reports within 24 hours and publish coordinated GitHub Security Advisories (`GHSA`) after remediation.

## Scope & Cryptographic Invariants

1. **Receipt & Attestation Verification (`@paxiom/receipts` & `paxiom-receipts`):**
   - Deterministic RFC 8785 JCS (`jcs-sha256`) and raw-byte (`raw-sha256`) payload hashing.
   - Strict RFC 8032 Ed25519 signature verification (`S < L` scalar malleability rejection and canonical base64 padding checks).
   - Pre-sign `18`-decimal (`10^16`) Base USDC quote-bomb blocking (`decimal_scale_bomb`).
2. **Dual-Silicon Measured-Boot `AMD SEV-SNP` + `AWS NitroTPM v2.0` Enclave Verification (`paxiom.sev-snp.v3`, `@paxiom/x402-guard`, `paxiom-x402-guard`, & `packages/sev-enclave-guest`):**
   - **Unified Kernel Image (`BOOTX64.EFI` UKI) Measured Before Guest Code Runs:** The enclave boots directly from a single reproducible UEFI PE/COFF Unified Kernel Image (`BOOTX64.EFI`) bundling the Linux kernel, locked kernel command line (`rdinit=/init`), and an immutable in-RAM `initramfs` containing zero `sshd`, zero `amazon-ssm-agent`, zero `cloud-init`, and zero block-disk mounts. Before guest execution begins, `UEFI` measures `BOOTX64.EFI` directly into `AWS NitroTPM` `PCR4` (`SHA-384`), Secure Boot state into `PCR7`, and any kernel command-line overrides into `PCR12`.
   - **Dual-Hardware Attestation Over the Same Ephemeral `X25519` Key:** Each 4-hour RAM-only `X25519` session key is simultaneously attested by:
     1. **AMD Secure Processor (`AMD SEV-SNP` `ATTESTATION_REPORT`, `1,184` bytes, `ECDSA-P384-SHA384`):** Verified offline against pinned AMD Root Key SHA-256 fingerprints (`Milan` and `Genoa`), enforcing `VMPL0` (`vmpl === 0`), `DEBUG=0`, expected `OVMF` `MEASUREMENT` (`7a89ccea...`), and `REPORT_DATA = SHA-512("paxiom.sev-snp.v3:<enclaveKeyId>:<x25519Pub>:<guestCodeSha256>:<allowlistCommitmentSha256>:<pcr4Hex>")`.
     2. **AWS Nitro Hypervisor (`AWS NitroTPM` `COSE_Sign1` Attestation Document, `ECDSA-P384-SHA384`):** Verified offline against the pinned AWS Nitro Root CA SHA-256 fingerprint (`64:1A:03:21:...`), binding `public_key` (`X25519` SPKI DER), `user_data` (`paxiom.nitrotpm.v1:...`), and hardware-measured `pcrs[4]`, `pcrs[7]`, and `pcrs[12]` reproducible from source via `aws/NitroTPM-Tools` (`nitro-tpm-pcr-compute --image BOOTX64.EFI`) and attested in Sigstore Rekor.
   - **Destination-Bound Single-Use Sealed Envelopes (`paxiom.enclave-seal.v2`):** Client-sealed `AES-256-GCM` envelopes bind `AAD = "paxiom.enclave-seal.v2:<enclaveKeyId>:<buyerEphemeralPub>:<egressPolicy>:<nonce>"` (`enclave-local` zero-egress in-enclave inspection, `byok:<provider>` pinned provider endpoint, or boot-frozen `allowlist` committed in `REPORT_DATA`), burn every envelope digest in enclave RAM on first unseal (`409 envelope_replay_rejected`), and perform zero decryption on `/enclave/probe-402` sizing probes.
3. **Explicit Epistemic & Non-Custodial Claim Boundary (`paxiom.claim-boundary.v1`):**
   - Receipts, ratings, and silicon attestations certify cryptographic wire parameters, payload digests, and historical telemetry observations only (`merchantOrSolvencyWarranty: false`, `paxiomBalanceSheetLiabilityUsd: 0`).

## Security Acknowledgments

We thank independent security researchers who have responsibly disclosed threat-model and verification findings under this policy:

- **Harry** (December 2026): Reported unbound upstream destination replay in `paxiom.enclave-seal.v1` and unmeasured guest self-assertion of `guestCodeSha256` / `operatorAccessPolicy` in `AMD SEV-SNP` `REPORT_DATA` prior to `paxiom.sev-snp.v3` (`AWS NitroTPM` `PCR4` Unified Kernel Image measured boot + `paxiom.enclave-seal.v2` single-use destination-bound envelopes).
