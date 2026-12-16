# Paxiom Stateless `AMD SEV-SNP` Enclave Guest (`paxiom.sev-snp.v2`)

Stateless, zero-dependency Node.js (`>= 20`) `AMD SEV-SNP` (`VMPL0`) enclave guest daemon ([`enclave-daemon.mjs`](enclave-daemon.mjs), `SHA-256: 8257ecfa92d9cd7a99f75a2b7aa8b0ac779bb8f5a26e6829ddcd6258b6668ba3`).

## Split-Key Trust Architecture & Zero-Operator Lockout

1. **Zero Secrets or Routing State Inside the TEE:** `enclave-daemon.mjs` holds no wallet keys, no database, and no persistent disk state. It generates an ephemeral `X25519` keypair strictly inside hardware-encrypted `AMD SEV-SNP` `VMPL0` memory every 4 hours, zeroes decrypted plaintext buffers (`decBuf.fill(0)`) immediately after JSON parsing, and seals replies with `AES-256-GCM` before leaving enclave RAM.
2. **Zero-SSH / Zero-SSM Operator Lockout (`zero-ssh-zero-ssm-imds-v2`):** Production enclave nodes boot with `sshd` and `amazon-ssm-agent` masked, port `22` closed, and a zero-permission IAM profile so not even the cloud account administrator can open an interactive shell inside a running enclave.
3. **Three-Party Independent Verification (Zero Paxiom Code Required):**
   - **AMD Silicon Root (`kdsintf.amd.com`):** Signs the `1,184`-byte `ATTESTATION_REPORT` (`ECDSA-P384-SHA384` via `ARK -> ASK -> VLEK`) over `VMPL0`, `DEBUG=0`, and `REPORT_DATA = SHA-512("paxiom.sev-snp.v2:<enclaveKeyId>:<x25519Pub>:<guestCodeSha256>:<operatorAccessPolicy>")`.
   - **Red Hat & AMD `VirTEE/snpguest` Independent CLI Verification:**
     ```bash
     # Verify live silicon report using official VirTEE snpguest (zero Paxiom code executed)
     mkdir -p /tmp/snp/certs
     curl -s https://api.paxiom.org/v1/x402/enclave/public-key > /tmp/snp/desc.json
     jq -r .hardwareAttestation.reportBase64 /tmp/snp/desc.json | base64 -d > /tmp/snp/report.bin
     jq -r .hardwareAttestation.vlekPem /tmp/snp/desc.json > /tmp/snp/certs/vlek.pem
     jq -r .hardwareAttestation.certChainPem /tmp/snp/desc.json | awk 'BEGIN{c=0} /BEGIN CERT/{c++} c==1{print > "/tmp/snp/certs/ask.pem"} c==2{print > "/tmp/snp/certs/ark.pem"}'
     snpguest verify certs /tmp/snp/certs
     snpguest verify attestation /tmp/snp/certs /tmp/snp/report.bin
     ```
   - **GitHub OIDC `SLSA Level 3` & Linux Foundation `Sigstore Rekor` Transparency Log:**
     ```bash
     # Verify SLSA build provenance of enclave-daemon.mjs against Sigstore Rekor
     gh attestation verify packages/sev-enclave-guest/enclave-daemon.mjs --repo k-luecke/paxiom-static
     sha256sum packages/sev-enclave-guest/enclave-daemon.mjs
     ```
