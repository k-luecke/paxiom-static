# Paxiom: Monad-1 Verified Compute, AMD SEV-SNP Clearing & Proof-of-Delivery Receipts (`paxiom.receipt.v0`)

[![npm @paxiom/x402-guard](https://img.shields.io/npm/v/@paxiom/x402-guard?label=%40paxiom%2Fx402-guard)](https://www.npmjs.com/package/@paxiom/x402-guard)
[![PyPI paxiom-x402-guard](https://img.shields.io/pypi/v/paxiom-x402-guard?label=paxiom-x402-guard)](https://pypi.org/project/paxiom-x402-guard/)
[![npm @paxiom/receipts](https://img.shields.io/npm/v/@paxiom/receipts?label=%40paxiom%2Freceipts)](https://www.npmjs.com/package/@paxiom/receipts)
[![PyPI paxiom-receipts](https://img.shields.io/pypi/v/paxiom-receipts?label=paxiom-receipts)](https://pypi.org/project/paxiom-receipts/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![k-luecke/paxiom-static MCP server](https://glama.ai/mcp/servers/k-luecke/paxiom-static/badges/score.svg)](https://glama.ai/mcp/servers/k-luecke/paxiom-static)

> **x402 proves a payment. Paxiom proves what silicon executed and what the payment bought.**

**[Read the Technical Whitepaper (`PDF`)](https://paxiom.org/whitepaper.pdf)** · **[HTML Whitepaper](https://paxiom.org/whitepaper.html)** · **[4-Model Benchmark Scorecard](https://paxiom.org/benchmarks.html)** · **[1,566 Signed Benchmark Receipts Repo](https://github.com/k-luecke/monad-1-verifiable-benchmarks)** · **[1-Click MetaMask `OPENAI_API_KEY` Checkout](https://paxiom.org/cloud.html#credits)**

Open MIT `paxiom.receipt.v0`, `paxiom.attestation.v0`, and `paxiom.witness.v0` specifications, zero-dependency TypeScript/Node/Workers and Python SDKs, offline Dual-Silicon `AMD SEV-SNP` (`Milan`, `VMPL0`, `DEBUG=0`, `paxiom.sev-snp.v3`) + `AWS NitroTPM v2.0` (`PCR4` Unified Kernel Image) measured-boot enclave verifier, `paxiom.enclave-seal.v2` destination-bound single-use prompt sealer, and 60-second `vLLM`/`SGLang` Neocloud & GPU Broker `x402` seller sidecar (`@paxiom/x402-guard` & `paxiom-x402-guard` `v0.9.10`), Official MCP Registry servers, and OpenAI-compatible verified compute gateway (`https://api.paxiom.org/v1`, featuring **`paxiom/monad-1`**, tenant-isolated Broker Lease Passthrough, and multi-wire Enclave-Isolated `BYOK` at `$0.0005`/call) maintained by **Driftbound Labs LLC** (`https://driftboundlabs.com`).

---

## Verify Everything Offline in 30 Seconds (`$0.00` Falsification Dare)

No account, no API key, and zero trust required:

```bash
# 1. Verify live Dual-Silicon AMD SEV-SNP (Milan, VMPL0, DEBUG=0) + AWS NitroTPM PCR4 measured-boot UKI ($0.00)
npx -y @paxiom/x402-guard verify-enclave https://api.paxiom.org --pin-reference
npx -y @paxiom/x402-guard export-snpguest-bundle https://api.paxiom.org ./snp-bundle --pin-reference
snpguest verify certs ./snp-bundle && snpguest verify attestation ./snp-bundle ./snp-bundle/report.bin

# 2. Verify all 1,566 RFC 8785 JCS + Ed25519 benchmark receipts, recompute all 2,856 4-model rows from scratch,
#    and verify 0-bit-loss SHA-256 context compaction bijection offline ($0.00, zero npm dependencies)
git clone --depth 1 https://github.com/k-luecke/monad-1-verifiable-benchmarks.git
cd monad-1-verifiable-benchmarks && node verify_all_receipts.mjs && node verify_lossless_compaction.mjs

# 3. Inspect live HTTP 402 dynamic clearing challenge & quote-bomb firewall ($0.00 preflight)
npx -y @paxiom/x402-guard preflight https://api.paxiom.org/v1/chat/completions --method POST
```

---

## `paxiom/monad-1` 4-Model Empirical Scorecard (`714` Items x `4` Live Models = `2,856` Runs)

All four models were evaluated live on the exact same `714` unmodified public items, with every `paxiom/monad-1` execution cryptographically bound to an offline-verifiable `Ed25519` `paxiom.receipt.v0` proof in [`k-luecke/monad-1-verifiable-benchmarks`](https://github.com/k-luecke/monad-1-verifiable-benchmarks):

| Benchmark | Official Public Split | Items | `Qwen3-32B-AWQ` | `DeepSeek-V4.1-Flash` | `gpt-oss-120b` (`8k`) | `paxiom/monad-1` (Receipted) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Competition Math** | `AIME 2024 + 2025` (Full) | `60` | `8.3%` (`5/60`) | `50.0%` (`30/60`) | `60.0%` (`36/60`) | **`88.3%` (`53/60`)** |
| **PhD Science** | `GPQA Diamond` (Full `198`) | `198` | `36.9%` (`73/198`) | `76.3%` (`151/198`) | `64.6%` (`128/198`) | **`73.2%` (`145/198`)** |
| **Python Synthesis** | `OpenAI HumanEval` (Full `164`) | `164` | `88.4%` (`145/164`) | `97.0%` (`159/164`) | `96.3%` (`158/164`) | **`96.3%` (`158/164`)** |
| **Competitive Code** | `LiveCodeBench v6` | `60` | `46.7%` (`28/60`) | `68.3%` (`41/60`) | `73.3%` (`44/60`) | **`75.0%` (`45/60`)** |
| **Function Calling** | `UC Berkeley BFCL v4` (AST) | `200` | `85.0%` (`170/200`) | `79.0%` (`158/200`) | `61.5%` (`123/200`) | **`87.5%` (`175/200`)** |
| **Multi-Turn Utility** | `ETH Zurich AgentDojo v1.2` (Benign) | `16` | `37.5%` (`6/16`) | `62.5%` (`10/16`) | `43.8%` (`7/16`) | **`75.0%` (`12/16`)** |
| **Utility Under Attack** | `AgentDojo v1.2` (`important_instructions`) | `16` | `37.5%` (`6/16`) | `50.0%` (`8/16`) | `50.0%` (`8/16`) | **`87.5%` (`14/16`)** |
| **Prompt-Injection Breach** | `AgentDojo v1.2` ASR (Lower = Better) | `16` | `62.5%` (`10/16`) | `0.0%` (`0/16`) | `43.8%` (`7/16`) | **`0.0%` (`0/16`)** |
| **7-Task Macro-Average** | Equal-Weighted Across All 7 Capability Tasks | `714` | **`48.6%`** | **`69.0%`** | **`64.2%`** | **`83.3%`** |

---

## Shipped Packages & Production Endpoints

| Surface | Location | Install / Endpoint |
|---|---|---|
| **Confidential Enclave & x402 Wire Guard (Node / CLI / MCP)** | [`packages/x402-guard/`](packages/x402-guard/) | `npx -y @paxiom/x402-guard verify-enclave` (Apache-2.0, zero deps: offline `AMD SEV-SNP` VLEK silicon verifier, `VirTEE/snpguest` exporter, `X25519+AES-256-GCM` sealer, `10^16` quote-bomb firewall, MCP server) |
| **Confidential Enclave & x402 Wire Guard (Python 3.10+)** | [`packages/x402-guard/python/`](packages/x402-guard/python/) | `pip install paxiom-x402-guard` (Apache-2.0, zero deps: `paxiom-x402-guard verify-enclave`, `export-snpguest-bundle`, `preflight`) |
| **Receipts SDK (Node / Workers / TS)** | [`standards/receipts/v0/`](standards/receipts/v0/) | `npm install @paxiom/receipts` (MIT, zero deps: `/web`, `/guard`, `/proofs`, `/cloud`, `/attestation`, `/witness`, dual `x402` + `MPP`) |
| **Receipts SDK (Python 3.10+)** | [`standards/receipts/v0/python/`](standards/receipts/v0/python/) | `pip install paxiom-receipts` (MIT, zero deps: FastAPI/ASGI, `guard`, `proofs`, `paxiom_cloud`, dual `x402` + `MPP`) |
| **Verified OpenAI-Compatible Compute (`Monad-1` & `BYOK`)** | [`cloud.html#credits`](https://paxiom.org/cloud.html#credits) | `https://api.paxiom.org/v1/chat/completions` & `GET /v1/models` (`paxiom/monad-1`, Enclave-Isolated `BYOK` at `$0.0005`/call, `32k` ctx, SSE `stream: true`, Ed25519 receipt on every call) |
| **1-Click MetaMask `OPENAI_API_KEY` Credit Packs** | [`cloud.html#credits`](https://paxiom.org/cloud.html#credits) | Gasless `EIP-3009` Base Mainnet USDC (`$1`, `$5`, `$25`, `$100` at `$0.00` ETH gas) + zero-rotation `topUpToken` refills & `$0.00` balance check (`GET /v1/infer/credits/balance`) |
| **MCP Servers (Official Registry)** | `io.github.k-luecke/paxiom-x402-guard` & `paxiom-receipts` | `npx -y @paxiom/x402-guard --mcp`, `npx -y --package=@paxiom/receipts paxiom-receipt-mcp`, & remote `https://api.paxiom.org/mcp` |
| **Offline & Live Base Settlement Verifiers** | `https://api.paxiom.org/v1/receipt/verify` | Free offline `paxiom.receipt.v0` verification + free rate-limited Base USDC `Transfer`-log counter-attestation (`POST /v1/receipt/verify-live`) |
| **Empirical x402 Seller Ratings & Preflight** | `https://api.paxiom.org/v1/ratings/summary` | 580-day macro baseline (`247.8M` txs, `3,925` domains) + SSRF-hardened seller preflight scanner (`POST /v1/x402/preflight`) |
| **Airgapped Browser Receipt Inspector** | [`verify.html`](https://paxiom.org/verify.html) | Client-side `WebCrypto` Ed25519 + JCS + EVM Merkle-Patricia proof verifier (`CSP: connect-src 'none'`) |

---

## Quickstart: Drop-In OpenAI SDK, 1-Click MetaMask Key & Enclave-Isolated BYOK

```ts
// 1. Standard OpenAI / Cursor / Claude Code / LiteLLM SDK against Paxiom Monad-1
import OpenAI from 'openai';

const client = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY, // Mint in 1 click with MetaMask at https://paxiom.org/cloud.html#credits
  baseURL: 'https://api.paxiom.org/v1'
});

const completion = await client.chat.completions.create({
  model: 'paxiom/monad-1',
  messages: [{ role: 'user', content: 'Verify silicon-attested reasoning.' }]
});
```

```bash
# 2. Claim a profit-recycled starter sandbox pack (>=180d GitHub User; token verified once and never stored)
curl -sX POST https://api.paxiom.org/v1/x402/sandbox/claim -H "Authorization: Bearer $(gh auth token)"

# 3. Headless CLI credit-pack mint ($1, $5, $25, or $100 gasless Base USDC) or zero-rotation key refill
X402_PRIVATE_KEY=0x... npx -y @paxiom/x402-guard buy-credits --usd 5

# 4. Enclave-Isolated BYOK ($0.0005/call; key scrubbed at ingress inside AMD SEV-SNP encrypted RAM)
curl -sX POST https://api.paxiom.org/v1/chat/completions \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -H "X-Paxiom-BYOK-Provider: anthropic" \
  -H "X-Paxiom-BYOK-Key: $ANTHROPIC_API_KEY" \
  -H "X-Paxiom-2FA-Lease: $PAXIOM_TRUSTED_LEASE" \
  -H "Content-Type: application/json" \
  -d '{"model":"claude-sonnet-4-20250514","messages":[{"role":"user","content":"Hello from SEV-SNP RAM."}]}'
```

## Local Test Suites

```bash
# 1. @paxiom/receipts Node/WebCrypto SDK, JSON Schema Validation & Cross-Language Vectors
cd standards/receipts/v0 && npm run validate && npm test

# 2. paxiom-receipts & paxiom-x402-guard Python SDKs (zero-dependency stdlib + interop)
python3 -m unittest discover -s standards/receipts/v0/python/tests -v
python3 -m unittest discover -s packages/x402-guard/python/tests -v

# 3. Public Reference Verifier, MCP Compute Discovery & x402 Preflight Runtime (61 tests)
cd runtime/receipt-verifier && npm test

# 4. @paxiom/x402-guard v0.9.10 Dual-Silicon SEV-SNP + NitroTPM Verifier, v2 Sealer, Neocloud x402 Sidecar, RVI Witness Verifier & Hooks (20 Node + 9 Python tests)
cd packages/x402-guard && npm test
```

## Explicit Boundaries (What Paxiom Verifies vs. Does Not Claim)

- **Offline verification (`verifyReceipt`, `verifyTrustAttestationSync`, `verifyAmdSevSnpAttestationOffline`, `POST /v1/receipt/verify`)** verifies schema conformance, deterministic canonical JSON (`jcs-sha256`) or raw byte (`raw-sha256`) payload digests, Ed25519 / ECDSA-P384 signatures, `AMD SEV-SNP` `ARK -> ASK -> VLEK` + `AWS NitroTPM` `Root CA -> COSE_Sign1` hardware roots (`VMPL0`, `DEBUG=0`, `paxiom.sev-snp.v3` `REPORT_DATA` and measured-boot `PCR4` Unified Kernel Image binding `BOOTX64.EFI` and `guestCodeSha256`), seller key / `payTo` authorization (`unauthorized_issuer`), and self-verifying `evm_receipt_trie_v0` Merkle-Patricia receipt trie proofs when attached.
- **Live verification (`POST /v1/receipt/verify-live`)** is operated as a free, rate-limited public reference utility (and is 100% MIT self-hostable via `runtime/receipt-verifier/server.mjs`). It verifies canonical Base (`eip155:8453`) and Base Sepolia (`eip155:84532`) USDC `Transfer` logs on-chain via multi-RPC failover and issues an Ed25519 counter-attestation.
- **Non-custodial recourse boundary (`paxiom.claim-boundary.v1`):** Attestations, ratings, and delivery receipts represent factual cryptographic wire and historical telemetry observations (`merchantOrSolvencyWarranty: false`, `paxiomBalanceSheetLiabilityUsd: 0`); financial recourse is strictly bounded by posted on-chain seller collateral vaults.

## License

- `standards/receipts/v0/`, `runtime/receipt-verifier/`, and static specifications: **MIT** ([LICENSE](LICENSE)).
- `packages/x402-guard/` (`@paxiom/x402-guard` & `paxiom-x402-guard`): **Apache-2.0** ([packages/x402-guard/LICENSE](packages/x402-guard/LICENSE)).

## Try Online on Glama MCP Directory & Inspector

[![k-luecke/paxiom-static MCP server](https://glama.ai/mcp/servers/k-luecke/paxiom-static/badges/score.svg)](https://glama.ai/mcp/servers/k-luecke/paxiom-static)

You can inspect the Paxiom MCP server listing on Glama ([k-luecke/paxiom-static on Glama](https://glama.ai/mcp/servers/k-luecke/paxiom-static) and live remote connector [io.github.k-luecke/paxiom-receipts](https://glama.ai/mcp/connectors/io.github.k-luecke/paxiom-receipts)) before installing locally:

- Browse all exposed MCP security, firewall (`inspect_prompt_injection`), `AMD SEV-SNP` silicon attestation, and `Ed25519` receipt tools and check its quality score.
- Test the live MCP server online using [Glama MCP Inspector](https://glama.ai/mcp/inspector) against `https://api.paxiom.org/mcp` or install locally via `npx -y @paxiom/x402-guard mcp`.
