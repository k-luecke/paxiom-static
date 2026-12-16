# `@paxiom/x402-guard` (`v0.4.0`)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Paxiom Cloud](https://img.shields.io/badge/Paxiom-Verified_Confidential_Compute-18181B)](https://paxiom.org/cloud.html)

Zero-dependency Node.js (`>= 20`) buyer-side pre-sign `x402` wire firewall, offline `AMD SEV-SNP` silicon enclave attestation verifier, client-side `X25519 + HKDF-SHA256 + AES-256-GCM` confidential prompt sealer, offline Ed25519 `paxiom.receipt.v0` verifier, and stdio MCP server.

## Core Capabilities

1. **Offline `AMD SEV-SNP` Silicon Enclave Verification (`verifyAmdSevSnpAttestationOffline` / `verify-enclave`):**
   - Verifies the `1,184`-byte `AMD SEV-SNP` hardware `ATTESTATION_REPORT` (`ECDSA-P384-SHA384`) and X.509 certificate chain (`ARK -> ASK -> VLEK/VCEK`) completely offline against pinned official AMD Root Key SHA-256 fingerprints (`Milan` and `Genoa`).
   - Enforces `VMPL0` (`vmpl === 0`), disabled guest debug (`(policy >> 19n) & 1n === 0n`), and cryptographic `REPORT_DATA` binding (`SHA-512("paxiom.sev-snp.v1:<enclaveKeyId>:<x25519PublicKeyBase64>")`) before sealing prompts.
2. **Client-Side Blind Enclave Sealing (`executeConfidentialChatCompletion` / `sealConfidentialPrompt`):**
   - Encrypts inference prompts locally in caller RAM to the silicon-attested `X25519` enclave session key so host operators never observe plaintext prompts or completions.
   - Verifies `encryptedInputSha256`, `encryptedOutputSha256`, and the Ed25519 `paxiom.receipt.v0` signature before unsealing the completion in local RAM.
3. **Pre-Sign `x402` Wire Firewall (`evaluatePreSignChallenge` / `preflight`):**
   - Blocks `18`-decimal (`10^16`) Base USDC quote-scale bombs, unbounded `Permit2` allowances, spoofed token contracts, and catalog-vs-wire `payTo` or price drift prior to signing irreversible `EIP-3009` authorizations.
4. **Non-Custodial Atomic Split Reference (`contracts/PaxiomAtomicClearingSplit.sol`):**
   - Reference Solidity contract and deterministic `computeAtomicClearingSplit` helper for single-transaction `EIP-3009` delivery-versus-payment split settlement.
5. **Explicit Claim & Liability Boundary (`PAXIOM_CLAIM_BOUNDARY`):**
   - All preflight checks, silicon verifications, and `paxiom.receipt.v0` receipts attest strictly to cryptographic wire parameters, payload integrity digests, and historical telemetry observations (`merchantOrSolvencyWarranty: false`, `paxiomBalanceSheetLiabilityUsd: 0`; financial recourse is strictly bounded to seller-staked collateral in posted on-chain seller bond vaults).

## CLI & MCP Quick Start

```bash
# 1. Verify live AMD SEV-SNP silicon attestation + Ed25519 authority key offline ($0.00, no wallet needed)
npx -y @paxiom/x402-guard verify-enclave https://api.paxiom.org

# 2. Pre-sign x402 wire check ($0.00 unpaid preflight)
npx -y @paxiom/x402-guard preflight https://api.paxiom.org/v1/chat/completions --method POST

# 3. Execute an AMD SEV-SNP confidential chat completion on Base Mainnet ($0.00 gas via EIP-3009)
export X402_PRIVATE_KEY="0x..."
npx -y @paxiom/x402-guard confidential-chat "Summarize ERC-3009 in one sentence."

# 4. Start stdio MCP server for Claude Desktop / Cursor / AgentKit
npx -y @paxiom/x402-guard --mcp
```

## Programmatic Usage (`Node.js >= 20` / TypeScript)

```ts
import {
  fetchAndVerifyEnclaveAttestation,
  executeConfidentialChatCompletion
} from '@paxiom/x402-guard';

// Offline cryptographic check of live AMD SEV-SNP VLEK silicon chain (VMPL0, DEBUG=0)
const attestation = await fetchAndVerifyEnclaveAttestation({
  paxiomApiUrl: 'https://api.paxiom.org',
  requireHardwareTee: true
});
if (!attestation.valid) {
  throw new Error('Hardware SEV-SNP attestation failed');
}

// End-to-end X25519+AES-256-GCM sealed prompt + Base USDC EIP-3009 + Ed25519 receipt check
const result = await executeConfidentialChatCompletion({
  privateKeyHex: process.env.X402_PRIVATE_KEY,
  prompt: 'Execute this confidential workload on verified KYB hardware.',
  paxiomApiUrl: 'https://api.paxiom.org',
  requireHardwareTee: true
});
console.log(result.completion, result.receiptId);
```

## Drop-In OpenAI SDK Compatibility (`https://api.paxiom.org/v1`)

For standard OpenAI / Cursor / LangChain workloads using a prepaid Stripe credit key (`pxm_live_...` from [paxiom.org/cloud.html](https://paxiom.org/cloud.html#mpp)), no custom SDK is required:

```ts
import OpenAI from 'openai';

const client = new OpenAI({
  apiKey: process.env.PAXIOM_API_KEY, // pxm_live_...
  baseURL: 'https://api.paxiom.org/v1'
});

const stream = await client.chat.completions.create({
  model: 'paxiom-spot-auto',
  stream: true,
  messages: [{ role: 'user', content: 'Hello from verified KYB open-weight compute.' }]
});
```

## License

Apache-2.0. Operated and maintained by [Driftbound Labs LLC](https://driftboundlabs.com) ([paxiom.org](https://paxiom.org)).
