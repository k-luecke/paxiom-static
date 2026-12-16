# Paxiom: Proof-of-Delivery Receipts & Confidential Spot Inference Clearing (`paxiom.receipt.v0`)

[![npm @paxiom/receipts](https://img.shields.io/npm/v/@paxiom/receipts?label=%40paxiom%2Freceipts)](https://www.npmjs.com/package/@paxiom/receipts)
[![PyPI paxiom-receipts](https://img.shields.io/pypi/v/paxiom-receipts?label=paxiom-receipts)](https://pypi.org/project/paxiom-receipts/)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/k-luecke/paxiom-static)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **x402 proves a payment. Paxiom proves what the payment bought and clears confidential workloads onto lowest-cost verified silicon.**

Open MIT `paxiom.receipt.v0`, `paxiom.attestation.v0`, and `paxiom.witness.v0` specifications, zero-dependency TypeScript/Node/Workers and Python SDKs, offline `AMD SEV-SNP` (`VMPL0`) silicon enclave verifier and `X25519 + AES-256-GCM` confidential prompt sealer (`@paxiom/x402-guard`), MCP servers, OpenAI-compatible spot inference clearing gateway (`https://api.paxiom.org/v1`), and specification site (`https://paxiom.org` and `https://paxiom.org/clearing`) maintained by **Driftbound Labs LLC** (`https://driftboundlabs.com`).

## Shipped Packages & Production Endpoints

| Surface | Location | Install / Endpoint |
|---|---|---|
| **Receipts SDK (Node / Workers / TS)** | [`standards/receipts/v0/`](standards/receipts/v0/) | `npm install @paxiom/receipts` (MIT, zero deps: `/web`, `/guard`, `/proofs`, `/cloud`, `/attestation`, `/witness`, dual `x402` + `MPP`) |
| **Receipts SDK (Python 3.10+)** | [`standards/receipts/v0/python/`](standards/receipts/v0/python/) | `pip install paxiom-receipts` (MIT, zero deps: FastAPI/ASGI, `guard`, `proofs`, `paxiom_cloud`, dual `x402` + `MPP`) |
| **Confidential Enclave & x402 Wire Guard** | [`packages/x402-guard/`](packages/x402-guard/) | `npx @paxiom/x402-guard verify-enclave` (Apache-2.0, zero deps: offline `AMD SEV-SNP` VLEK silicon verifier, `X25519+AES-256-GCM` sealer, `10^16` decimal-bomb firewall, MCP server) |
| **Confidential Spot Inference Clearing** | [`clearing.html`](https://paxiom.org/clearing) | `https://api.paxiom.org/v1/chat/completions` & `GET /v1/models` (OpenAI SDK drop-in via Stripe `pxm_live_...` or Base USDC `x402`, `32k` ctx, `4,096` out, SSE `stream: true`, 5-min live ISO LMP routing) |
| **MCP Servers (Official Registry)** | `io.github.k-luecke/paxiom-receipts` | `npx -y --package=@paxiom/receipts paxiom-receipt-mcp`, `npx -y @paxiom/x402-guard --mcp`, & `https://api.paxiom.org/mcp` |
| **Offline Receipt Verifier Mirror** | `https://api.paxiom.org/v1/receipt/verify` | Free public reference: schema, Ed25519 signature, signer pinning, and `jcs-sha256` / `raw-sha256` output binding |
| **Live Base Settlement Verifier** | `https://api.paxiom.org/v1/receipt/verify-live` | Free public reference (60 req/min/IP): verifies Base / Base Sepolia USDC `Transfer` logs + Ed25519 counter-attestation |
| **Empirical x402 Seller Ratings** | `https://api.paxiom.org/v1/ratings/summary` | 580-day macro baseline (`247.8M` txs, `3,925` domains) with Sybil, wash-loop, and decimal-bomb hazard flags |
| **x402 Seller Preflight Scanner** | `https://api.paxiom.org/v1/x402/preflight` | Free public reference (30 req/min/IP): SSRF-hardened pre-payment quote, asset, key-discovery, and receipt-readiness scan |
| **Cloud Audit Vault & Billing** | [`cloud.html`](https://paxiom.org/cloud.html) | Universal prepaid compute credit packs (`$5` / `$25` / `$100`), SHA-256 hash-chained compliance vault (`paxiomCloud`), & signed EVM pre-flight |
| **Verifier Key Discovery** | `https://api.paxiom.org/.well-known/x402-keys.json` | Published Ed25519 signing & delivery-witness public keys (also W3C `did:web` at `/.well-known/did.json`) |

## Quickstart: Drop-In OpenAI SDK & Hardware `AMD SEV-SNP` Verification

```ts
// 1. Standard OpenAI / Cursor / LangChain SDK against verified KYB low-LMP silicon
import OpenAI from 'openai';

const client = new OpenAI({
  apiKey: process.env.PAXIOM_API_KEY, // pxm_live_... from https://paxiom.org/clearing
  baseURL: 'https://api.paxiom.org/v1'
});

const stream = await client.chat.completions.create({
  model: 'paxiom-spot-auto', // or Qwen/Qwen3-32B-AWQ, openai/gpt-oss-120b
  stream: true,
  messages: [{ role: 'user', content: 'Clear onto lowest-LMP verified silicon.' }]
});
```

```bash
# 2. Inspect live KYB open-weight model catalog & 5-minute synced ISO electricity LMPs ($/MWh)
curl -s https://api.paxiom.org/v1/models

# 3. Verify live AMD SEV-SNP Milan silicon VLEK chain offline (VMPL0, DEBUG=0, SHA-512 REPORT_DATA)
npx -y @paxiom/x402-guard verify-enclave https://api.paxiom.org
```

## Local Test Suites

```bash
# 1. @paxiom/receipts Node/WebCrypto SDK, JSON Schema Validation & Cross-Language Vectors (98 tests)
cd standards/receipts/v0 && npm run validate && npm test

# 2. paxiom-receipts Python SDK (zero-dependency stdlib + cross-language interop)
cd standards/receipts/v0 && python3 -m unittest discover -s python/tests -v

# 3. Public Reference Verifier, Stripe/OpenAI Metering Proxy & x402 Preflight Runtime (58 tests)
cd runtime/receipt-verifier && npm test

# 4. @paxiom/x402-guard Offline AMD SEV-SNP Verifier, X25519 Enclave Sealer & Pre-Sign Firewall (6 tests)
cd packages/x402-guard && npm test
```

## Explicit Boundaries (What Paxiom Verifies vs. Does Not Claim)

- **Offline verification (`verifyReceipt`, `verifyTrustAttestationSync`, `verifyAmdSevSnpAttestationOffline`, `POST /v1/receipt/verify`)** verifies schema conformance, deterministic canonical JSON (`jcs-sha256`) or raw byte (`raw-sha256`) payload digests, Ed25519 / ECDSA-P384 signatures, `AMD SEV-SNP` `ARK -> ASK -> VLEK` hardware roots (`VMPL0`, `DEBUG=0`), seller key / `payTo` authorization (`unauthorized_issuer`), and self-verifying `evm_receipt_trie_v0` Merkle-Patricia receipt trie proofs when attached. Bare on-chain transaction hashes without proof bundles are reported honestly as `settlement_claimed_not_checked` without calling RPC.
- **Live verification (`POST /v1/receipt/verify-live`)** is operated as a free, rate-limited public reference utility (and is 100% MIT self-hostable via `runtime/receipt-verifier/server.mjs`). It verifies canonical Base (`eip155:8453`) and Base Sepolia (`eip155:84532`) USDC `Transfer` logs on-chain via multi-RPC failover and issues an Ed25519 counter-attestation.
- **Non-custodial recourse boundary (`paxiom.claim-boundary.v1`):** Attestations, ratings, and delivery receipts represent factual cryptographic wire and historical telemetry observations (`merchantOrSolvencyWarranty: false`, `paxiomBalanceSheetLiabilityUsd: 0`); financial recourse is strictly bounded by posted on-chain seller collateral vaults.

## License

- `standards/receipts/v0/`, `runtime/receipt-verifier/`, and static specifications: **MIT** ([LICENSE](LICENSE)).
- `packages/x402-guard/` (`@paxiom/x402-guard`): **Apache-2.0** ([packages/x402-guard/LICENSE](packages/x402-guard/LICENSE)).
