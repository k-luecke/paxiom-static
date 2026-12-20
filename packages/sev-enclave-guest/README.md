# Paxiom Dual-Silicon Measured-Boot `AMD SEV-SNP` + `AWS NitroTPM` UKI Guest (`paxiom.sev-snp.v3`)

Stateless, zero-dependency Unified Kernel Image (`BOOTX64.EFI`) and Node.js (`>= 20`) `AMD SEV-SNP` (`VMPL0`) + `AWS NitroTPM v2.0` enclave guest ([`enclave-daemon.mjs`](enclave-daemon.mjs), `SHA-256: 372646679245f7b80cf87d7d4fe4978b410a7eb19be4a5babee0ed284eddf54d`).

## Threat Model & Measured-Boot Invariants

1. **Platform-Measured Unified Kernel Image (`BOOTX64.EFI` -> `NitroTPM PCR4`):**
   - On public cloud `AMD SEV-SNP` instances, the `SEV-SNP` `MEASUREMENT` register measures the cloud provider's `OVMF` UEFI firmware (`7a89ccea...`), while `REPORT_DATA` is guest-supplied.
   - To cryptographically prove the exact guest kernel, `initramfs`, and `enclave-daemon.mjs` running inside `VMPL0` encrypted memory, [`build-uki.sh`](build-uki.sh) compiles a single reproducible UEFI PE/COFF Unified Kernel Image (`BOOTX64.EFI`). Before any guest code runs, `OVMF` measures `BOOTX64.EFI` into hardware-protected `AWS NitroTPM` `PCR4` (`SHA-384`) and kernel command-line overrides into `PCR12`.
   - The `initramfs` PID 1 ([`initramfs-init.sh`](initramfs-init.sh)) mounts only virtual/in-RAM filesystems (`proc`, `sysfs`, `devtmpfs`, `tmpfs`), never mounts any block disk, contains **zero `sshd`**, **zero `amazon-ssm-agent`**, and **zero `cloud-init`**, and parses IMDSv2 configuration strictly via `JSON.parse()` ([`bootstrap-imds-certs.mjs`](bootstrap-imds-certs.mjs)).
2. **Destination-Bound, Single-Use Envelopes (`paxiom.enclave-seal.v2`) & Zero-Egress Confinement:**
   - Every sealed envelope binds `AAD = "paxiom.enclave-seal.v2:<enclaveKeyId>:<buyerEphemeralPublicKey>:<egressPolicy>:<nonce>"` (`HKDF-SHA256` contexts `paxiom.enclave.req.v2` / `paxiom.enclave.res.v2`).
   - Supported `egressPolicy` modes:
     - `enclave-local`: `100%` in-envelope compute (`/enclave/inspect-sealed` prompt-injection and tool-call confinement inside `SEV-SNP` RAM with zero outbound network sockets).
     - `byok:<provider>`: Decrypts inside `SEV-SNP` RAM and dispatches strictly to the hardcoded canonical `HTTPS` API origin for `<provider>` (ignoring any caller/router `upstream.url`).
     - `allowlist`: Dispatches strictly to `HTTPS` origins whose SHA-256 digests were frozen at boot and committed into `REPORT_DATA` (`allowlistCommitmentSha256`), with public-unicast DNS verification and `redirect: 'error'`.
   - **Strict Single-Use Replay Burn & Zero-Decryption `402` Probes:** Every envelope digest is burned in enclave RAM on first valid AEAD authentication (`409 envelope_replay_rejected` on replay). `/enclave/probe-402` never decrypts `confidentialEnvelope` and rejects `byok:*` and `enclave-local` envelopes.

## Independent Third-Party Verification (`$0.00`)

```bash
# 1. Verify BOTH AMD SEV-SNP (ARK -> ASK -> VLEK, VMPL0, DEBUG=0) AND AWS NitroTPM (Root CA -> COSE_Sign1 -> PCR4) offline
npx -y @paxiom/x402-guard verify-enclave https://api.paxiom.org \
  --require-measured-boot \
  --require-zero-operator

# 2. Independent verification via official Red Hat / AMD VirTEE snpguest
npx -y @paxiom/x402-guard export-snpguest-bundle https://api.paxiom.org /tmp/snp --require-measured-boot
snpguest verify certs /tmp/snp
snpguest verify attestation /tmp/snp /tmp/snp/report.bin

# 3. Reproduce BOOTX64.EFI & precompute expected PCR4/PCR7/PCR12 from source via AWS NitroTPM-Tools, or verify Sigstore Rekor provenance
gh attestation verify packages/sev-enclave-guest/enclave-daemon.mjs --repo k-luecke/paxiom-static
bash packages/sev-enclave-guest/build-uki.sh /tmp/paxiom-uki-out
cat /tmp/paxiom-uki-out/pcr-measurements.json
```
