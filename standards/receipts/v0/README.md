# Paxiom Receipt v0 (`@paxiom/receipts` `v0.9.10` & `paxiom-receipts` `v0.9.10`)

**License:** MIT · **Status:** Open protocol specification, conformance vectors, zero-dependency Node.js (ESM + CommonJS), Cloudflare Workers / WebCrypto (`@paxiom/receipts/web`), Rolling Trust Attestation Verifier (`paxiom.attestation.v0`), Delivery Witness Verifier (`paxiom.witness.v0`), Buyer Policy Firewall & Bonded Recourse Client (`@paxiom/receipts/guard`), Offline MPT & EIP-1186 Proofs (`@paxiom/receipts/proofs`), Cloud Audit Vault Client (`@paxiom/receipts/cloud`), & Python SDKs (`x402` + `MPP`), and free public reference verifier, delivery witness relay & reputation/bond directory (`https://api.paxiom.org`).

> **x402 proves a payment. Paxiom proves what the payment bought.**

A **`paxiom.receipt.v0` delivery receipt** binds **HTTP request, `x402` or Machine Payments Protocol (`MPP`) payment terms, settlement claim, and delivered response payload** into a single Ed25519-signed envelope carried in `Payment-Receipt` (and `X-Paxiom-Receipt`). Together with short-lived **`paxiom.attestation.v0` Rolling Trust Attestations** (`X-Paxiom-Attestation`) and **`paxiom.witness.v0` Delivery Witness Tokens** (`POST /v1/witness/relay`), it is **100% open, free, and vendor-neutral**: any `x402` or `MPP` resource server on Base, EVM, Circle Arc, Tempo, Stripe SPT, or Solana can mint receipts and attach trust badges with zero dependencies, and any buyer wallet or agent router can verify both offline in `<0.4 ms` with only a public key.

See [`x402-delivery-receipt-extension.md`](./x402-delivery-receipt-extension.md) for the formal **`x402` v2 `delivery-receipt` & `paxiom.attestation.v0` extension specification**.

## What's New in `v0.9.10`

- **Unified `v0.9.10` Distribution Release & Dual-Silicon Enclave Hardening (`@paxiom/x402-guard` / `paxiom-x402-guard` / `paxiom-x402` Helm):**
  - Synchronized SDK, MCP registry, Kubernetes Helm/OCI, and reference verifier release accompanying `EC-01`–`EC-10` AMD SEV-SNP + AWS NitroTPM measured-boot hardening (canonical Base64 single-use replay burn, HTTP `400` fail-closed `--confidential` streaming lock, mandatory `PCR0`/`PCR4`/`PCR12`/allowlist pinning, `MIGRATE_MA=0` + timestamp freshness, strict CBOR parser bounds, and Python fail-closed signature verification).

## What's New in `v0.9.8`

- **Witnessed Delivery Relay (`POST /v1/witness/relay`) & Offline `paxiom.witness.v0` Verifier (`verifyDeliveryWitnessSync`, `verifyDeliveryWitness`, `verify_delivery_witness`):**
  - SSRF-hardened public gateway relay (`validatePublicHttpsTarget`, dedicated `PAXIOM_WITNESS_SIGNING_KEY_PEM`, `redirect: "manual"`, 20s timeout, 256 KiB cap) proxies a buyer's paid `GET`/`POST` call, observes the raw delivered bytes and seller `Payment-Receipt` (`receiptHash`), and signs an Ed25519 `paxiom.witness.v0` token exposed via `witnessKeys` in `/.well-known/paxiom-keys.json`.
  - Pure Web-Standard offline verifier (`@paxiom/receipts/witness`, zero `node:*`, zero `Buffer`) and Python `verify_delivery_witness` validate witness schema, freshness, `trustedWitnessPublicKeys`, `bodySha256`, and `receiptHash` offline.
- **Guarded Witnessed Calls & Payer-Bound Bonded Recourse (`createGuardedFetch({ witness: { relayUrl } })`, `create_guarded_opener(witness_relay_url=...)`):**
  - Routes paid calls transparently through `POST {relayUrl}/v1/witness/relay`, rebuilds the HTTP response so Gate 2 runs unchanged, attaches `witnessToken` to the outcome and `fraudEvidence`, and forwards `witnessToken` + `observedBodyBase64` in `autoReportFraud` / `submitFraudProof` (omitting `buyerRecipient` unless it matches `receipt.payload.payment.payer`, and handling `202` `disputeRecorded: true` responses gracefully).

## What's New in `v0.7.0`

- **Bonded Seller Tier (`tier: "bonded"`) & `RefundVoucherV0` Buyer Recourse (`submitFraudProof` / `submit_fraud_proof`, `getBondStatus` / `get_bond_status`):**
  - Offline `<0.4 ms` Gate 1 bond-cap enforcement (`requireBondedTier`, `requireBondedTierAboveAtomic` against `payload.bondedMaxPerCallAtomic` in `paxiom.attestation.v0`), paired with live bond coverage lookup (`GET /v1/bonds/status`, `POST /v1/bonds/sync`).
  - Submitting a verified non-repudiable Gate 2 delivery fraud proof (`POST /v1/reputation/fraud-proof`) against an active bonded seller with a `0x` `buyerRecipient` returns a signed EIP-712 **`RefundVoucherV0`** (`claimId`, `vaultAddress`, `chainId`, `sellerPayTo`, `originHash`, `buyerRecipient`, `refundUsdcAtomic`, `deadline`, `signature`) redeemable on-chain for USDC.
- **Automated Gate 2 Fraud Reporting (`autoReportFraud` / `auto_report_fraud`):**
  - `createGuardedFetch` (`@paxiom/receipts/guard`) and `create_guarded_opener` (`paxiom_receipts.guard`) support opt-in fail-open `autoReportFraud` / `auto_report_fraud`: when Gate 2 returns `action: "VOID"` with `fraudEvidence.nonRepudiable === true`, the guard submits the cryptographic fraud proof, attaches `fraudReport` and `refundVoucher` to the decision, and invokes `onRefundVoucher(voucher, report)` (`on_refund_voucher`).
- **Ecosystem Directory Feeds, Live SVG Shields & MCP `submit_fraud_proof` (`GET /v1/directory/feed`, `GET /v1/badge.svg`):**
  - Multi-format public seller catalog feeds (`?format=paxiom|x402|mcp|oasf`) for agent routers and facilitators, embeddable SVG trust & bond shields (`/v1/badge.svg?origin=...`), MCP tool `submit_fraud_proof`, and 100% Node.js + Python `paxiom-receipts==0.7.0` parity.

## What's New in `v0.6.0`

- **Offline Rolling Trust Attestations (`paxiom.attestation.v0` — `verifyTrustAttestationSync`, `verifyTrustAttestation`, `decodeAttestationHeader`, `encodeAttestationHeader`):**
  - Short-lived Ed25519 seller trust badges attached in `PaymentRequired.extensions["delivery-receipt"].attestation`, `WWW-Authenticate: Payment ..., paxiom_attestation="<token>"`, `X-Paxiom-Attestation`, and MCP `tools/list` `_meta.paxiom.attestation`.
  - Pure Web-Standard offline verification (`<0.4 ms`, zero `node:*` imports, zero `Buffer`, zero network I/O on `402` challenges) enforcing `expectedOrigin`, `expectedPayTo`, `expectedNetwork`, bounded rolling TTL (`<= 24h`), and `trustedAttesterPublicKeys` (`PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS`).
- **Buyer Firewall Padlock Policies (`STRICT_BUYER_PADLOCK_POLICY`, `requireTrustAttestationAboveAtomic`, `minSellerOrganicScore`):**
  - Gate 1 (`evaluatePreSignPolicy` & `createGuardedFetch` in `@paxiom/receipts/guard` / `paxiom_receipts.guard`) automatically extracts and verifies `paxiom.attestation.v0` badges on `402` challenges before invoking any wallet signer — requiring a valid authority-signed badge above `requireTrustAttestationAboveAtomic` and enforcing opaque authority summary thresholds (`minSellerOrganicScore`, `minSellerFulfillmentBps`, `minSellerTier`), with a ready-to-use `STRICT_BUYER_PADLOCK_POLICY` preset.
- **Opt-In Seller `autoAttest` & MCP Tool Badges (`attachPaxiomMcpBadge` / `attach_paxiom_mcp_badge`):**
  - Seller middleware (`withPaxiomReceipt`, `createReceiptMiddleware`, `PaxiomReceiptMiddleware`) supports opt-in background renewal (`autoAttest: true` via `POST /v1/attestation/renew`) to attach fresh `X-Paxiom-Attestation` badges automatically off the critical path, while `attachPaxiomMcpBadge` injects `_meta.paxiom.attestation` into MCP `tools/list` descriptors.
- **Public Seller Reputation Directory & MCP Tools (`GET /v1/reputation`, `GET /v1/reputation/leaderboard`, `POST /v1/reputation/fraud-proof`):**
  - Free public JSON feeds for opaque authority-attested seller reputation summaries (`tier`, `organicScore`, `fulfillmentBps`, `verifiedDeliveries30d`, `uniquePayers30d`), cryptographic `FraudEvidenceRecord` submission, and MCP tools `verify_trust_attestation` and `check_seller_reputation` across Node.js and Python `paxiom-receipts==0.6.0`.

## What's New in `v0.5.0`

- **Collision-Free Machine Payments Protocol (`MPP` / `mpp.dev`) + `x402` Dual-Rail Support (`withPaxiomReceipt`, `createReceiptMiddleware`, `PaxiomReceiptMiddleware`, `verifyResponseReceipt`):**
  - Auto-parses both `x402` v2 headers (`parseX402Headers`) and `MPP` headers (`parseMppHeaders` / `decodeMppReceiptHeader` across `WWW-Authenticate: Payment`, `Authorization: Payment`, Stripe Shared Payment Tokens `spt`, and Tempo `eip155:4217` / `eip155:42431`).
  - **Zero header collision with `mppx`:** When an upstream `mppx` seller emits its own `Payment-Receipt` settlement header, Paxiom preserves `Payment-Receipt` untouched and cryptographically binds its SHA-256 digest and payment reference into `X-Paxiom-Receipt`; buyer verifiers (`verifyResponseReceipt` / `verify_response_receipt`) validate both single-rail and dual-rail responses transparently while rejecting conflicting `paxiom.receipt.v0` header smuggling.
- **`WWW-Authenticate: Payment` Challenge Parsing in `@paxiom/receipts/guard` (`paxiom_receipts.guard`):**
  - `extractPaymentChallenges` and `evaluatePreSignPolicy` parse RFC 9110 `WWW-Authenticate: Payment` challenges alongside `x402` `PAYMENT-REQUIRED` headers so buyer spend caps, origin allow/deny lists, and recipient pinning apply uniformly across `x402` and `MPP`.
- **Zero-Dependency Cloud Audit Vault Client (`@paxiom/receipts/cloud` & Python `paxiom_receipts.cloud`):**
  - `paxiomCloud({ apiKey })` / `paxiom_cloud(api_key=...)` (`createCloudVaultSink` / `create_cloud_vault_sink`) plugs directly into `onReceipt` (and `@paxiom/receipts/guard` events) for tamper-evident SHA-256 hash-chained receipt retention, automatic Base USDC `verified_settled` RPC counter-attestation, and formula-safe CSV / Ed25519-signed JSON compliance exports (`listEntries`, `exportAudit`), alongside Paxiom-signed Base/EVM `Multicall3` pre-flight simulation (`POST /v1/evm/preflight`).
- **Dual ESM + CommonJS (`nodenext`) & Python `0.5.0` Parity:** Every subpath (`.`, `./web`, `./guard`, `./proofs`, `./cloud`) ships native ESM (`.mjs` / `.d.mts`) and CommonJS (`require()`, `.cjs` / `.d.cts`) with 100% Python `paxiom-receipts==0.5.0` parity.

## What's New in `v0.4.0`

- **Zero-Dependency Offline MPT, EIP-1186 & EVM Receipt-Trie Verifier (`@paxiom/receipts/proofs` & Python `paxiom_receipts.proofs`):**
  - **Pure Keccak-256, Strict Canonical RLP & Ethereum MPT (`keccak256Hex`, `rlpEncode`, `rlpDecode`, `verifyMptProof`, `buildMptProof`):** Implements 24-round `Keccak-f[1600]` (`0x01` pad), Yellow Paper Appendix B canonical RLP (rejecting malleable prefixes, non-minimal lengths, trailing bytes, and deep nesting), and Appendix D Modified Merkle-Patricia Trie walking & building (including `< 32`-byte inline child nodes and authenticated exclusion proofs) with **zero external dependencies**, zero `node:*` imports, and zero `Buffer` references.
  - **Offline EIP-1186 State & Storage Verification (`verifyAccountProof`, `verifyStorageProof`, `verifyEip1186Proof`, `computeEip3009AuthStateSlot`):** Verify `eth_getProof` account tuples, storage slot inclusions, `0x0` storage exclusions, and EIP-3009 USDC `authorizationState` consumption completely offline against a block `stateRoot`.
  - **First-Party Paying-Wallet Settlement Verification (`trustedTxReceipt` in `verifyReceipt()` & `verifyWalletTxReceiptSync`):** Non-custodial agent wallets that broadcast the payment themselves can pass their own JSON-RPC `eth_getTransactionReceipt(txHash)` result directly into `verifyReceipt(receipt, { output, expectedPayTo, expectedPayer, trustedTxReceipt })` (Node, CommonJS, and pure WebCrypto `@paxiom/receipts/web`) to deterministically verify `status === 0x1` and canonical Circle USDC `Transfer(payer, payTo, >= amountAtomic)` logs locally across Ethereum (`eip155:1`), Ethereum Sepolia (`eip155:11155111`), Base (`eip155:8453`), Base Sepolia (`eip155:84532`), Arbitrum (`eip155:42161` / `eip155:421614`), Optimism (`eip155:10`), Polygon (`eip155:137`), and Circle Arc (`eip155:5042` / `eip155:5042002`) — or custom tokens via `trustedTokenAddress` — with zero external verifier calls.
  - **Offline EVM Receipt-Trie USDC Settlement Proofs (`buildReceiptTrieProof`, `verifyEvmReceiptProof`, `verifyUsdcSettlementProof`):** Reconstruct and verify transaction receipt inclusion proofs (`status === 1` + canonical ERC-20 `Transfer(payer, payTo, amount)`) across Legacy, EIP-2718 (`0x01`–`0x04`), and OP-Stack (`0x7e` deposit) receipts on **Ethereum (`eip155:1`), Base (`eip155:8453`), Base Sepolia (`eip155:84532`), Arbitrum (`eip155:42161`), Optimism (`eip155:10`), Polygon (`eip155:137`), and Circle Arc (`eip155:5042` / `eip155:5042002`)**.
  - **Signed Block Root Attestations (`paxiom.root.v0` — `issueRootAttestation`, `verifyRootAttestation`):** Upgrade offline `verifyReceipt()` and strict `evaluateDeliveryArbiter(..., { allowUncheckedSettlementClaim: false })` checks from `settlement_claimed_not_checked` to **`verified` (`checks.settlement = 'verified_settled'`, `checks.proof = 'verified'`)** via buyer `trustedRoots` or Ed25519-signed root attestations (`Payment-Settlement-Proof` header).
  - **ERC-8021 Builder Code & `x402` Schema 2 CBOR Attribution (`encodeErc8021Suffix`, `appendErc8021Suffix`, `decodeErc8021Suffix`):** Zero-dependency encoding, appending, and strict decoding of trailing `0x8021...8021` calldata attribution suffixes (Schemas 0, 1, and RFC 8949 Deterministic CBOR Schema 2).
  - **Dual ESM + CommonJS (`nodenext`) Support:** Every entrypoint (`.`, `./web`, `./guard`, `./proofs`) ships both native ESM (`.mjs` / `.d.mts`) and CommonJS (`require()`, `.cjs` / `.d.cts`).

## What's New in `v0.3.0`

- **Two-Gate Buyer Policy Firewall & `AuthCaptureEscrow` Arbiter (`@paxiom/receipts/guard` & Python `paxiom_receipts.guard`):**
  - **Gate 1 (`evaluatePreSignPolicy`):** Evaluates `402 Payment Required` challenges *before* invoking any wallet signer — enforcing HTTPS transport, origin allow/deny lists, reservation-safe `BigInt` atomic caps (`maxPerCallAtomic`, `maxPerOriginWindowAtomic`, `maxSessionAtomic`), `payTo` pinning, automatic upgrade from irreversible `exact` above `maxUnescrowedExactAtomic` to Coinbase `AuthCaptureEscrow` (`auth-capture`), and strict `PaymentInfo` (`operator`, `maxFeeBps`, `authorizationExpiry`) bounds.
  - **Gate 2 (`evaluateDeliveryArbiter` & `createGuardedFetch`):** Gates escrow `CAPTURE` vs. `VOID` on HTTP 2xx bounds, Ed25519 `Payment-Receipt` verification, request/query/body & payment anti-replay binding, and caller `validateContent()` predicates — emitting a non-repudiable `FraudEvidenceRecord` under the seller's `keyId` when signed bogus content is rejected and tripping a per-origin circuit breaker.
  - Zero `node:*` imports and zero `Buffer` tokens — runs identically in Node.js `>=18`, Cloudflare Workers, Deno, Bun, and browsers.

## What's New in `v0.2.1`

- **Pure WebCrypto / Cloudflare Workers / Browser Subpath (`@paxiom/receipts/web`):** Zero `node:*` imports (`node:crypto`, `node:fs`) and zero `Buffer` references anywhere in its module graph or `.d.ts` declarations (`src/web.d.ts`). Uses only standard `globalThis.crypto.subtle` (`Ed25519` + `SHA-256`), `Uint8Array`, `TextEncoder`/`TextDecoder`, and `fetch` — bundles directly into Cloudflare Workers without `nodejs_compat` or `@types/node`, Vercel Edge, Deno Deploy, and browsers while remaining 100% byte-identical with Node and Python PKCS#8 PEM keys and signatures.
- **W3C `did:web` Discovery (`/.well-known/did.json`):** `discoverIssuerKeys()` resolves Ed25519 `JsonWebKey2020` verification methods per `x402` `offer-receipt` §4.5.1 alongside `/.well-known/x402-keys.json` and `/.well-known/paxiom-keys.json`.

## What's New in `v0.2.0`

- **Vendor-neutral `Payment-Receipt` header + settlement fields:** Middleware and verifiers emit and inspect `Payment-Receipt` alongside `X-Paxiom-Receipt`, and use vendor-neutral `settlement.checkedByVerifier` + `trustedVerifierPublicKeys` (while preserving 100% backward compatibility with `v0.1.x` `checkedByPaxiom` fixtures).
- **Signer authorization (`unauthorized_issuer`) & `/.well-known/x402-keys.json` discovery:** `discoverIssuerKeys()` / `discover_issuer_keys()` fetches a seller's published Ed25519 keys, and `verifyReceipt()` / `verify_receipt()` enforces `expectedIssuerPublicKeys` and `expectedPayTo` so spoofed keys never pass as `verified`.
- **Dual `jcs-sha256` + `raw-sha256` payload hashing:** Automatically canonicalizes JSON responses via RFC 8785 JCS and hashes Markdown, plain text, CSV, images, PDFs, and binary responses (`<= 256 KiB`) via `raw-sha256` alongside `delivery.statusCode`.
- **Native `x402` v2 header auto-parsing & Solana + CAIP-2 support:** Seller middleware decodes `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`, and `PAYMENT-REQUIRED` automatically to bind CAIP-2 `network` (`eip155:8453`, `solana:...`), `amountAtomic`, `payer`, `payTo`, and EVM `0x` or Solana base58 `transactionHash`.
- **100% Free Public Reference Endpoints (`https://api.paxiom.org`):** Offline verification (`/v1/receipt/verify`), pre-payment seller safety preflight (`/v1/x402/preflight`), and live Base/Base-Sepolia USDC on-chain settlement counter-attestation (`/v1/receipt/verify-live`) are all **free, rate-limited public reference utilities** — no API keys or micropayment paywalls required.

## Install & Quick Start

```bash
# Node.js / TypeScript / Edge (zero dependencies, MIT):
npm install @paxiom/receipts

# Python 3.10+ / FastAPI / ASGI (zero dependencies, MIT):
pip install paxiom-receipts
```

```js
import {
  generateReceiptKeyPair,
  withPaxiomReceipt,
  discoverIssuerKeys,
  verifyResponseReceipt,
  preflightX402,
  verifyReceiptLive
} from '@paxiom/receipts';
```

- **CLI (zero install):** `npx @paxiom/receipts --help`
- **MCP stdio server:** `npx -y --package=@paxiom/receipts paxiom-receipt-mcp`
- **Free Public Reference API (`https://api.paxiom.org`):**
  - `GET https://api.paxiom.org/.well-known/x402-keys.json` — published verifier & attester Ed25519 keys
  - `POST https://api.paxiom.org/v1/receipt/verify` — free offline verification
  - `POST https://api.paxiom.org/v1/x402/preflight` — free rate-limited pre-payment `x402` seller readiness & canonical Circle USDC check
  - `POST https://api.paxiom.org/v1/receipt/verify-live` — free rate-limited Base / Base Sepolia USDC `Transfer` log verification + Ed25519 counter-attestation
  - `GET https://api.paxiom.org/v1/reputation?origin=https://seller.example` — public authority-attested seller reputation summary
  - `GET https://api.paxiom.org/v1/bonds/status?origin=https://seller.example` — public seller USDC bond coverage & `bondedMaxPerCallAtomic` lookup (`POST /v1/bonds/sync` to refresh on-chain deposit state)
  - `GET https://api.paxiom.org/v1/reputation/leaderboard` & `GET https://api.paxiom.org/v1/directory/feed?format=paxiom|x402|mcp|oasf` — public directory & multi-format ecosystem catalog feeds of verified and bonded `x402` & `MPP` sellers
  - `GET https://api.paxiom.org/v1/badge.svg?origin=https://seller.example` — live SVG trust & bond tier status shield
  - `POST https://api.paxiom.org/v1/attestation/renew` & `POST https://api.paxiom.org/v1/reputation/fraud-proof` — seller rolling badge renewal & Gate 2 cryptographic fraud-proof ingestion (returning optional signed `RefundVoucherV0`)

## Seller Middleware (`withPaxiomReceipt` & `createReceiptMiddleware`)

Wrap any Fetch handler (`Cloudflare Workers`, `Next.js`, `Hono`, `Bun`, `Deno`) or Express / Node `http.Server` route. The middleware auto-parses `x402` v2 `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` headers, hashes JSON (`jcs-sha256`) or non-JSON (`raw-sha256`) payloads, and attaches both `Payment-Receipt` and `X-Paxiom-Receipt`:

```js
import { generateReceiptKeyPair, withPaxiomReceipt } from '@paxiom/receipts';

const keys = generateReceiptKeyPair({ keyId: 'seller-key-01' });

export const POST = withPaxiomReceipt(
  async () => Response.json({ forecast: 'sunny', tempC: 23 }),
  {
    privateKey: keys.privateKeyPem,
    issuer: {
      name: 'weather-seller',
      uri: 'https://seller.example',
      keyId: keys.keyId,
      payTo: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4',
      keysUri: 'https://seller.example/.well-known/x402-keys.json'
    },
    serviceName: 'Weather Forecast API'
  }
);
```

### Pure Cloudflare Workers / Edge / Browser (`@paxiom/receipts/web`)

For Workers or Edge projects compiled with `@cloudflare/workers-types` (`lib: ["ES2022", "WebWorker"]`) and **no `nodejs_compat` or `@types/node`**, import from `@paxiom/receipts/web`:

```ts
import {
  withPaxiomReceipt,
  issueReceipt,
  verifyReceipt,
  publicKeyFromPrivateKey
} from '@paxiom/receipts/web';

export default {
  async fetch(request: Request, env: { PAXIOM_PRIVATE_KEY_PEM: string }): Promise<Response> {
    const handler = withPaxiomReceipt(
      async () => Response.json({ ok: true }),
      {
        privateKey: env.PAXIOM_PRIVATE_KEY_PEM,
        issuer: { name: 'edge-seller', keyId: 'edge-1' }
      }
    );
    return handler(request);
  }
};
```

## Buyer Verification & Signer Authorization

```js
import {
  discoverIssuerKeys,
  verifyResponseReceipt,
  preflightX402,
  verifyReceiptLive
} from '@paxiom/receipts';

// 1. Free pre-payment seller safety scan (catches non-Circle USDC spoofing & payTo bait-and-switch):
const scan = await preflightX402('https://seller.example/v1/query', {
  maxBudgetAtomic: '10000',
  expectedNetwork: 'eip155:8453'
});
if (scan.verdict === 'block') throw new Error('Unsafe x402 quote');

// 2. Discover seller's pinned Ed25519 keys from /.well-known/x402-keys.json:
const keyDoc = await discoverIssuerKeys('https://seller.example');

// 3. Verify Payment-Receipt / X-Paxiom-Receipt offline with signer + payTo authorization:
const delivery = verifyResponseReceipt(paidResponse, {
  output: parsedBody,
  expectedIssuerPublicKeys: keyDoc.ok ? keyDoc.publicKeys : undefined,
  expectedPayTo: scan.report?.selectedQuote?.payTo
});

// 4. Optional free on-chain Base USDC Transfer confirmation + counter-attestation:
if (delivery.trustState === 'settlement_claimed_not_checked') {
  const live = await verifyReceiptLive(delivery.receipt, {
    output: parsedBody,
    expectedPayTo: scan.report?.selectedQuote?.payTo
  });
}
```

## Rolling Trust Attestations & Buyer Firewall Padlock (`v0.6.0`)

```js
import {
  verifyTrustAttestationSync,
  verifyTrustAttestation,
  attachPaxiomMcpBadge,
  withPaxiomReceipt
} from '@paxiom/receipts';
import {
  STRICT_BUYER_PADLOCK_POLICY,
  evaluatePreSignPolicy
} from '@paxiom/receipts/guard';

// 1. Offline <0.4 ms badge verification (zero network calls):
const badge = verifyTrustAttestationSync(xPaxiomAttestationHeader, {
  expectedOrigin: 'https://seller.example',
  expectedPayTo: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4',
  expectedNetwork: 'eip155:8453'
});

// 2. Gate 1 Buyer Firewall padlock policy before signing any >microcap payment:
const gate1 = evaluatePreSignPolicy(
  { url: 'https://seller.example/v1/query', response: response402 },
  {
    ...STRICT_BUYER_PADLOCK_POLICY,
    requireTrustAttestationAboveAtomic: '10000',
    minSellerOrganicScore: 80
  }
);

// 3. Opt-in seller background badge renewal (`autoAttest`) & MCP tool metadata (`attachPaxiomMcpBadge`):
const wrappedHandler = withPaxiomReceipt(handler, {
  privateKey: sellerPrivateKeyPem,
  issuer: { name: 'weather-seller', uri: 'https://seller.example', keyId: 'k1', payTo },
  autoAttest: true
});
const advertisedTools = mcpTools.map((tool) => attachPaxiomMcpBadge(tool, cachedAttestationToken));
```

## Conformance & Self-Tests

```bash
# Validate JSON Schema + cryptographic test vectors:
npm --prefix standards/receipts/v0 run validate

# Run Node.js SDK, CLI, HTTP server, and MCP unit tests:
npm --prefix standards/receipts/v0 test

# Run Python 3.10+ zero-dependency SDK + Node<->Python cross-language tests:
python3 -m unittest discover -s standards/receipts/v0/python/tests -v
```

### Reverse-Proxy & Middleware Operator Notes (`nginx` + `@x402/express`)
- **Middleware ordering:** Mount `createReceiptMiddleware(...)` **before** `@x402/express` payment middleware so the receipt wrapper intercepts the response *after* settlement and sees `PAYMENT-RESPONSE`.
- **nginx `proxy_buffer_size`:** Emitting both `Payment-Receipt` and `X-Paxiom-Receipt` adds ~`4.6 KB` of response headers (`~2.3 KB` each), which overflows nginx's default `4k` `proxy_buffer_size` and turns paid `200` responses into `502 Bad Gateway` after settlement. Increase nginx proxy header buffers on your seller upstream:
  ```nginx
  proxy_buffer_size 16k;
  proxy_buffers 4 16k;
  ```
