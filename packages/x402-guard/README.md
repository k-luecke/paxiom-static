[![k-luecke/paxiom-static MCP server](https://glama.ai/mcp/servers/k-luecke/paxiom-static/badges/score.svg)](https://glama.ai/mcp/servers/k-luecke/paxiom-static)

# `@paxiom/x402-guard` (`v0.6.0`)


## Standalone `AMD SEV-SNP` Prompt-Injection & Tool-Call Firewall (`0.0%` AgentDojo Breach Rate)

Keep calling **Anthropic, OpenAI, Bedrock, or Vertex** directly without handing over your LLM API keys. Verify untrusted web/email/RAG/MCP context and proposed `tool_calls` inside `AMD SEV-SNP` encrypted RAM (`<5 ms`, zero retention) before executing privileged tools:

```bash
# Run a $0.00 live enclave adversarial demo right from your terminal:
npx -y @paxiom/x402-guard inspect --demo
```

```js
import { assertToolCallsConfined } from '@paxiom/x402-guard';

// Throws PaxiomToolConfinementError if untrusted prompt injection taints any tool parameter.
// Works with $29/mo Firewall keys, $5-$100 Card/Apple Pay/USDC packs ($0.0005/scan), or x402 ($0.001).
const clearance = await assertToolCallsConfined({
  apiKey: process.env.PAXIOM_API_KEY, // Get instant key at https://paxiom.org/cloud.html#guard
  trustedIntent: userPrompt,
  untrustedContext: scrapedWebpageOrEmail,
  proposedToolCalls: llmResponse.tool_calls
});
```

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Paxiom Cloud](https://img.shields.io/badge/Paxiom-Verified_Confidential_Compute-18181B)](https://paxiom.org/cloud.html)

Zero-dependency Node.js (`>= 20`) buyer-side pre-sign `x402` wire firewall, offline `AMD SEV-SNP` silicon enclave attestation verifier, client-side `X25519 + HKDF-SHA256 + AES-256-GCM` confidential prompt sealer, offline Ed25519 `paxiom.receipt.v0` verifier, and stdio MCP server.

> **Python SDK Available:** `pip install paxiom-x402-guard` provides 1:1 `AMD SEV-SNP` silicon verification, `x402` wire preflight, and blind `X25519 + AES-256-GCM` confidential prompt sealing for Python (`>= 3.10`).

## Core Capabilities

1. **Offline `AMD SEV-SNP` Silicon Enclave Verification (`verifyAmdSevSnpAttestationOffline` / `verify-enclave`):**
   - Verifies the `1,184`-byte `AMD SEV-SNP` hardware `ATTESTATION_REPORT` (`ECDSA-P384-SHA384`) and X.509 certificate chain (`ARK -> ASK -> VLEK/VCEK`) completely offline against pinned official AMD Root Key SHA-256 fingerprints (`Milan` and `Genoa`).
   - Enforces `VMPL0` (`vmpl === 0`), disabled guest debug (`(policy >> 19n) & 1n === 0n`), and cryptographic `REPORT_DATA` binding (`paxiom.sev-snp.v1` and `paxiom.sev-snp.v2` silicon guest-code SHA-256 + `zero-ssh-zero-ssm-imds-v2` zero-operator-access binding) before sealing prompts.
2. **Zero-Paxiom-Code Third-Party Auditability (`export-snpguest-bundle` + `Sigstore Rekor`):**
   - Exports the live binary `report.bin` (`1,184` bytes) and `vlek.pem` / `asvk.pem` / `ark.pem` chain for independent verification using Red Hat and AMD's official open-source Rust tool [`VirTEE/snpguest`](https://github.com/virtee/snpguest) plus GitHub `SLSA Level 3` / Linux Foundation `Sigstore Rekor` provenance (`gh attestation verify`).
3. **Client-Side Blind Enclave Sealing (`executeConfidentialChatCompletion` / `sealConfidentialPrompt`):**
   - Encrypts inference prompts locally in caller RAM to the silicon-attested `X25519` enclave session key so host operators never observe plaintext prompts or completions. Supports both prepaid `PAXIOM_API_KEY` (`pxm_live_...`) and gasless Base Mainnet USDC `EIP-3009` (`X402_PRIVATE_KEY`).
   - Verifies `encryptedInputSha256`, `encryptedOutputSha256`, and the Ed25519 `paxiom.receipt.v0` signature before unsealing the completion in local RAM.
4. **Pre-Sign `x402` Wire Firewall (`evaluatePreSignChallenge` / `preflight`):**
   - Blocks `18`-decimal (`10^16`) Base USDC quote-scale bombs, unbounded `Permit2` allowances, spoofed token contracts, and catalog-vs-wire `payTo` or price drift prior to signing irreversible `EIP-3009` authorizations.
5. **Explicit Claim & Liability Boundary (`PAXIOM_CLAIM_BOUNDARY`):**
   - All preflight checks, silicon verifications, and `paxiom.receipt.v0` receipts attest strictly to cryptographic wire parameters, payload integrity digests, and historical telemetry observations (`merchantOrSolvencyWarranty: false`, `paxiomBalanceSheetLiabilityUsd: 0`; financial recourse is strictly bounded to seller-staked collateral in posted on-chain seller collateral vaults).

## 1-Command Local OpenAI-to-`x402` Proxy (`OpenClaw`, `Cline`, `Roo Code`, `Cursor`, `Continue`, `ElizaOS`)

Standard AI coding and agent tools speak OpenAI `Bearer` HTTP rather than native `HTTP 402` `EIP-3009` Base USDC signatures. Run the zero-dependency local proxy on `127.0.0.1:4020/v1` to turn any OpenAI-compatible agent harness into a native per-call `x402` buyer with automatic pre-sign quote-bomb protection and offline `Ed25519` `paxiom.receipt.v0` verification:

```bash
# Start local OpenAI-compatible x402 proxy on http://127.0.0.1:4020/v1
# (Auto-generates ~/.paxiom/agent-wallet.json [0600] if X402_PRIVATE_KEY / PAXIOM_API_KEY is unset)
npx -y @paxiom/x402-guard proxy --port 4020 --model paxiom/monad-1

# Optional: add --confidential to seal every prompt end-to-end (X25519 + AES-256-GCM) to Paxiom's AMD SEV-SNP enclave
npx -y @paxiom/x402-guard proxy --port 4020 --confidential

# Print ready-to-paste provider config for OpenClaw, Cline, Continue, or shell env
npx -y @paxiom/x402-guard print-config --target openclaw
npx -y @paxiom/x402-guard print-config --target cline
```

## CLI & MCP Quick Start

```bash
# 1. Verify live AMD SEV-SNP silicon attestation + Ed25519 authority key offline ($0.00, no wallet needed)
npx -y @paxiom/x402-guard verify-enclave https://api.paxiom.org

# 2. Independent third-party verification using official AMD/Red Hat VirTEE snpguest + Sigstore Rekor
npx -y @paxiom/x402-guard export-snpguest-bundle https://api.paxiom.org ./snp-bundle
snpguest verify certs ./snp-bundle
snpguest verify attestation ./snp-bundle ./snp-bundle/report.bin

# 3. Claim a profit-recycled 5-request GitHub developer sandbox pack (>=180d GitHub User, token never stored)
curl -sX POST https://api.paxiom.org/v1/x402/sandbox/claim -H "Authorization: Bearer $(gh auth token)"

# 4. Or mint an instant T+0 $1.00 Base USDC Bearer Credit Pack (drop-in OPENAI_API_KEY for Cursor / OpenAI SDK / LiteLLM)
X402_PRIVATE_KEY=0x... npx -y @paxiom/x402-guard buy-credits

# 5. Execute an AMD SEV-SNP confidential chat completion (via PAXIOM_API_KEY or X402_PRIVATE_KEY)
export PAXIOM_API_KEY="pxm_live_..."
npx -y @paxiom/x402-guard confidential-chat "Summarize ERC-3009 in one sentence."

# 6. Pre-sign x402 wire check ($0.00 unpaid preflight) & stdio MCP server
npx -y @paxiom/x402-guard preflight https://api.paxiom.org/v1/chat/completions --method POST
npx -y @paxiom/x402-guard --mcp
```

## Programmatic Usage (`Node.js >= 20` / TypeScript)

```ts
import {
  fetchAndVerifyEnclaveAttestation,
  executeConfidentialChatCompletion
} from '@paxiom/x402-guard';

const attestation = await fetchAndVerifyEnclaveAttestation({
  paxiomApiUrl: 'https://api.paxiom.org',
  requireHardwareTee: true
});
if (!attestation.valid) {
  throw new Error('Hardware SEV-SNP attestation failed');
}

// Works with either apiKey (pxm_live_...) or privateKeyHex (0x... Base USDC EIP-3009)
const result = await executeConfidentialChatCompletion({
  apiKey: process.env.PAXIOM_API_KEY,
  prompt: 'Execute this confidential workload inside verified AMD SEV-SNP memory.',
  paxiomApiUrl: 'https://api.paxiom.org',
  requireHardwareTee: true
});
console.log(result.completion, result.receiptId);
```

## Drop-In OpenAI SDK Compatibility (`https://api.paxiom.org/v1`)

For standard OpenAI / Cursor / LangChain / LiteLLM workloads using a prepaid credit key (`pxk_...` or `pxm_live_...` from [paxiom.org/cloud.html](https://paxiom.org/cloud.html#credits)), no custom SDK is required:

```ts
import OpenAI from 'openai';

const client = new OpenAI({
  apiKey: process.env.PAXIOM_API_KEY, // 1-click MetaMask mint at https://paxiom.org/cloud.html#credits
  baseURL: 'https://api.paxiom.org/v1'
});

const stream = await client.chat.completions.create({
  model: 'paxiom/monad-1',
  stream: true,
  messages: [{ role: 'user', content: 'Hello from AMD SEV-SNP verified open-weight compute.' }]
});
```

## License

Apache-2.0. Operated and maintained by [Driftbound Labs LLC](https://driftboundlabs.com) ([paxiom.org](https://paxiom.org)).

## Try Online on Glama MCP Directory & Inspector

[![k-luecke/paxiom-static MCP server](https://glama.ai/mcp/servers/k-luecke/paxiom-static/badges/score.svg)](https://glama.ai/mcp/servers/k-luecke/paxiom-static)

You can inspect the Paxiom MCP server listing on Glama ([k-luecke/paxiom-static on Glama](https://glama.ai/mcp/servers/k-luecke/paxiom-static) and live remote connector [io.github.k-luecke/paxiom-receipts](https://glama.ai/mcp/connectors/io.github.k-luecke/paxiom-receipts)) before installing locally:

- Browse all exposed MCP security, firewall (`inspect_prompt_injection`), `AMD SEV-SNP` silicon attestation, and `Ed25519` receipt tools and check its quality score.
- Test the live MCP server online using [Glama MCP Inspector](https://glama.ai/mcp/inspector) against `https://api.paxiom.org/mcp` or install locally via `npx -y @paxiom/x402-guard mcp`.
