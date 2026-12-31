[![k-luecke/paxiom-static MCP server](https://glama.ai/mcp/servers/k-luecke/paxiom-static/badges/score.svg)](https://glama.ai/mcp/servers/k-luecke/paxiom-static)

# `@paxiom/x402-guard` (`v0.10.0`)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-k-luecke-paxiom-static-ebdc81cf/badge.svg)](https://www.tensorblock.co/mcp/servers/github-k-luecke-paxiom-static-ebdc81cf)

## Standalone `AMD SEV-SNP` Prompt-Injection & Tool-Call Firewall (`0.0%` AgentDojo Breach Rate)

Keep calling **Anthropic, OpenAI, Bedrock, or Vertex** directly without handing over your LLM API keys. Verify untrusted web/email/RAG/MCP context and proposed `tool_calls` inside `AMD SEV-SNP` encrypted RAM (`<5 ms`, zero retention) before executing privileged tools.

### 1. 1-Command Security Hooks for `Claude Code` & `Cursor`

Protect every `Bash`, `Write`, `Edit`, `WebFetch`, and `MCP` tool execution against indirect prompt injection, hijacked arguments, metadata SSRF, and exfiltration beacons (local read-only file navigation like `Read`/`Grep`/`Glob` fast-allows in `0 ms`):

```bash
# Optional: set your $49/mo Firewall key or $5-$100 Credit Pack key (https://paxiom.org/cloud.html#guard)
export PAXIOM_API_KEY="pxm_live_..."

# Install pre-execution security hook in Claude Code (~/.claude/settings.json, or add --project)
npx -y @paxiom/x402-guard install-claude-hook

# Install fail-closed shell & MCP security hooks in Cursor (~/.cursor/hooks.json, or add --project)
npx -y @paxiom/x402-guard install-cursor-hook

# Run a $0.00 live enclave adversarial demo right from your terminal:
npx -y @paxiom/x402-guard inspect --demo
```

### 2. 1-Line Middleware for Vercel AI SDK (`generateText` / `streamText`) & Node.js

```js
import { generateText } from 'ai';
import { guardVercelTools, assertToolCallsConfined } from '@paxiom/x402-guard';

// Option A: Wrap an entire Vercel AI SDK tools map in 1 line.
// Automatically separates user intent from untrusted tool/MCP results in toolCallOptions.messages!
const result = await generateText({
  model: yourAnthropicOrOpenAiModel,
  messages,
  tools: guardVercelTools(
    { transferUsdc, sendEmail, runSql },
    { apiKey: process.env.PAXIOM_API_KEY }
  )
});

// Option B: Explicit pre-execution assertion in any custom agent loop
const clearance = await assertToolCallsConfined({
  apiKey: process.env.PAXIOM_API_KEY, // Instant key at https://paxiom.org/cloud.html#guard
  trustedIntent: userPrompt,
  untrustedContext: scrapedWebpageOrEmail,
  proposedToolCalls: llmResponse.tool_calls
});
```

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Paxiom Cloud](https://img.shields.io/badge/Paxiom-Verified_Confidential_Compute-18181B)](https://paxiom.org/cloud.html)

Zero-dependency Node.js (`>= 20`) `AMD SEV-SNP` prompt-injection firewall, `Claude Code` & `Cursor` pre-execution security hooks, Vercel AI SDK tool middleware, pre-sign `x402` wire firewall, offline silicon enclave attestation verifier, client-side `X25519 + HKDF-SHA256 + AES-256-GCM` confidential prompt sealer, offline Ed25519 `paxiom.receipt.v0` verifier, and stdio MCP server.

> **Python SDK Available (`v0.10.0`):** `pip install paxiom-x402-guard` provides `@paxiom_guard_tool` (sync + async for OpenAI Agents SDK, FastAPI, PydanticAI), `guard_langchain_tools` (LangChain / LangGraph), `Claude Code` & `Cursor` hook installers, dual-silicon `AMD SEV-SNP` + `AWS NitroTPM` offline measured-boot verification, `paxiom.enclave-seal.v2` destination-bound sealing, `verify_broker_interval_witness_offline` for GPU SPV / RVI rollup audits, and `x402` wire preflight for Python (`>= 3.10`) with zero required dependencies.

> **60-Second Kubernetes Helm Injector (`paxiom.org/x402-sidecar: "true"`), GPU Broker `x402` Sidecar & RVI Bordereau Export (`v0.10.0`):** Install cluster-wide via `helm repo add paxiom https://paxiom.org/charts && helm install paxiom-x402 paxiom/paxiom-x402 -n paxiom-system --create-namespace --set defaults.payTo=0xYourBaseUsdcAddress` (or `oci://ghcr.io/k-luecke/charts/paxiom-x402`, pre-baked non-root OCI image `ghcr.io/k-luecke/paxiom-x402-guard:0.10.0` with `<80 ms` boot) and annotate any `vLLM`, `SGLang`, or `KServe` Pod with `paxiom.org/x402-sidecar: "true"`, or run standalone via `npx -y @paxiom/x402-guard neocloud-sidecar --pay-to 0xYourBaseUsdcAddress --upstream http://127.0.0.1:8000/v1/chat/completions --disclosure-mode zero_topology`. Ready-to-run templates for SF Compute, Shadeform, Prime Intellect, and Hyperbolic live in [`examples/brokers/`](./examples/brokers/) and [`packages/k8s/helm/paxiom-x402`](../k8s/helm/paxiom-x402/). SPV lenders and Residual Value Insurance (`RVI`) underwriters pull 22-column UMR-keyed Collateral Performance Bordereau CSVs via `format=bordereau&umr=B0801RVI2027DEMO` and verify live `O(k)` Merkle interval witness rollups (`DOI: 10.5281/zenodo.25503228`) offline via `npx -y @paxiom/x402-guard verify-rollup "https://api.paxiom.org/v1/partner/rollup?brokerId=demo-rvi-witness&includeWitness=true" --rollup-key pxr_demo_rvi_witness_2027_public_verify`.

## Core Capabilities

1. **Causal Parameter-Taint Firewall & Agent Hooks (`inspectPromptInjection`, `guardVercelTools`, `install-claude-hook`, `install-cursor-hook`):**
   - Evaluates `(trustedIntent, untrustedContext, proposedToolCalls)` inside `AMD SEV-SNP` (`VMPL0`, `DEBUG=0`) encrypted RAM (`<5 ms`, zero retention) and returns an Ed25519-signed `paxiom.receipt.v0` pre-execution clearance receipt.
   - Separates Anthropic `tool_result` blocks inside `role: "user"` JSONL transcripts from human user prompts so untrusted MCP/file/web tool outputs can never impersonate user intent.
2. **Dual-Silicon Measured-Boot `AMD SEV-SNP` + `AWS NitroTPM` Enclave Verification (`verifyAmdSevSnpAttestationOffline` & `verifyNitroTpmAttestationOffline`):**
   - Verifies the `1,184`-byte `AMD SEV-SNP` hardware `ATTESTATION_REPORT` (`ECDSA-P384-SHA384`, `ARK -> ASK -> VLEK/VCEK`, `VMPL0`, `DEBUG=0`, `OVMF` `MEASUREMENT`) AND the `AWS NitroTPM v2.0` `COSE_Sign1` hardware attestation document (`ECDSA-P384-SHA384`, pinned AWS Nitro Root CA `64:1A:03:21:...`) completely offline.
   - Cryptographically links the active `X25519` public key to hardware-measured `PCR4` (`SHA-384` of the Unified Kernel Image `BOOTX64.EFI` containing the Linux kernel, locked cmdline, and zero-SSH / zero-SSM / zero-cloud-init / zero-disk `initramfs`), refusing unmeasured self-asserted `REPORT_DATA` claims whenever `--require-measured-boot`, `--require-zero-operator`, or `--expected-pcr4` is requested.
   - Seals prompts with `paxiom.enclave-seal.v2` (`AAD = paxiom.enclave-seal.v2:<keyId>:<buyerPub>:<egressPolicy>:<nonce>`), binding destination policy (`enclave-local`, `byok:<provider>`, or `allowlist`) and single-use replay protection into the AEAD authentication tag.
3. **Zero-Paxiom-Code Third-Party Auditability (`export-snpguest-bundle` + `aws/NitroTPM-Tools` + `Sigstore Rekor`):**
   - Exports the live binary `report.bin` (`1,184` bytes), `nitrotpm-attestation.cose`, and `vlek.pem` / `ask.pem` / `ark.pem` chain for independent verification using Red Hat and AMD's [`VirTEE/snpguest`](https://github.com/virtee/snpguest), AWS's [`NitroTPM-Tools`](https://github.com/aws/NitroTPM-Tools) (`nitro-tpm-pcr-compute --image BOOTX64.EFI`), and Sigstore Rekor provenance (`gh attestation verify`).
4. **Client-Side Blind Enclave Sealing (`executeConfidentialChatCompletion` / `sealConfidentialPrompt`):**
   - Encrypts inference prompts locally in caller RAM to the silicon-attested `X25519` enclave session key so host operators never observe plaintext prompts or completions. Supports both prepaid `PAXIOM_API_KEY` (`pxm_live_...`) and gasless Base Mainnet USDC `EIP-3009` (`X402_PRIVATE_KEY`).
   - Verifies `encryptedInputSha256`, `encryptedOutputSha256`, and the Ed25519 `paxiom.receipt.v0` signature before unsealing the completion in local RAM.
5. **Pre-Sign `x402` Wire Firewall (`evaluatePreSignChallenge` / `preflight`) & Claim Boundary (`PAXIOM_CLAIM_BOUNDARY`):**
   - Blocks `18`-decimal (`10^16`) Base USDC quote-scale bombs, unbounded `Permit2` allowances, spoofed token contracts, and catalog-vs-wire `payTo` or price drift prior to signing irreversible `EIP-3009` authorizations.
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
console.log(result.completion, result.receiptVerification?.receiptId);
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
- Test the live MCP server online using [Glama MCP Inspector](https://glama.ai/mcp/inspector) against `https://api.paxiom.org/mcp` or install locally via `npx -y @paxiom/x402-guard --mcp`.
