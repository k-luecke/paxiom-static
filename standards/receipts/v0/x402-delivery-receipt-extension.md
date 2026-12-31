# Extension: Proof-Bound Delivery Receipts (`delivery-receipt`)

- **Extension Identifier:** `delivery-receipt`
- **Wire Envelope Versions:** `paxiom.receipt.v0` (delivery receipt), `paxiom.attestation.v0` (rolling trust attestation), & `paxiom.witness.v0` (delivery witness token; reference implementation `0.10.0`)
- **HTTP Response Headers:** `Payment-Receipt` (compatibility alias: `X-Paxiom-Receipt`), `X-Paxiom-Attestation`
- **Pre-Payment & MCP Trust Badge Carriages:** `PaymentRequired.extensions["delivery-receipt"].attestation`, `WWW-Authenticate: Payment ..., paxiom_attestation="<token>"`, `X-Paxiom-Attestation`, and MCP `tools/list` `_meta.paxiom.attestation`
- **Signer Key Discovery:** `GET /.well-known/x402-keys.json` or W3C `did:web` (`GET /.well-known/did.json`)
- **License:** MIT (open specification, test vectors, TypeScript/Node.js/WebCrypto & Python 3.10+ zero-dependency reference SDKs)

---

## 1. Motivation & Gap Analysis

The core `x402` v2 HTTP transport proves that a client authorized payment (`PAYMENT-SIGNATURE`) and that a facilitator or resource server accepted or settled it (`PAYMENT-RESPONSE`). However, `PAYMENT-RESPONSE` and existing offer/settlement receipt drafts bind only **payment terms and settlement metadata** — they do not bind **what HTTP request was executed** or **what response bytes were delivered in return**.

Without a cryptographic 4-way binding across **(1) request, (2) payment terms, (3) settlement claim, and (4) delivered output**, autonomous agents, wallets, and API routers cannot detect or audit:

1. **Bait-and-switch / truncated delivery:** A resource server settles an EIP-3009 or Solana transfer and returns an empty `{}`, stale cached error, or altered payload.
2. **Receipt replay across queries:** A seller replays a valid settlement receipt from an earlier call against a different request body or URL.
3. **Spoofed receipt signers:** An intermediary or untrusted proxy strips the seller's response and attaches a self-signed receipt under an unpinned ephemeral key.
4. **Silent JSON-only failure:** Paid endpoints returning Markdown, plain text, CSV, images, audio, or PDFs cannot use JSON-only canonicalization without either failing or omitting output hashes.
5. **Overstated settlement finality:** Offline verifiers cannot distinguish between a seller *claiming* a transaction hash settled and an independent verifier *confirming* the on-chain transfer log.

The `delivery-receipt` extension defines a compact, zero-dependency, chain-agnostic Ed25519 envelope that closes all five gaps in a single HTTP header.

---

## 2. Protocol Flow & Extension Negotiation

### 2.1 `402 Payment Required` Advertisement (Optional)

A resource server MAY advertise `delivery-receipt` support inside `PaymentRequired.extensions` on its `402` challenge or `/.well-known/x402.json` discovery document:

```json
{
  "x402Version": 2,
  "accepts": [
    {
      "scheme": "exact",
      "network": "eip155:8453",
      "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      "amount": "2000",
      "payTo": "0xSellerRecipientAddress..."
    }
  ],
  "extensions": {
    "delivery-receipt": {
      "info": {
        "receiptVersion": "paxiom.receipt.v0",
        "header": "Payment-Receipt",
        "keysUri": "https://seller.example/.well-known/x402-keys.json",
        "canonicalization": ["jcs-sha256", "raw-sha256"],
        "keyIds": ["seller-key-01"]
      },
      "attestation": "eyJhdHRlc3RhdGlvblZlcnNpb24iOiJwYXhpb20uYXR0ZXN0YXRpb24udjAiLCJwYXlsb2FkIjp7..."
    }
  }
}
```

### 2.1.1 Rolling Trust Attestations (`paxiom.attestation.v0`)

While `paxiom.receipt.v0` proves *post-payment* payload delivery, autonomous buyers evaluating an unfamiliar `402` challenge or MCP tool listing often need a sub-millisecond *pre-payment* trust check before signing an irreversible transfer. A resource server MAY attach a short-lived, authority-counter-signed **`paxiom.attestation.v0`** badge (unpadded RFC 4648 §5 base64url-encoded UTF-8 JSON, `<= 16 KiB`, or inline JSON object) across four interoperable wire carriages:

1. **`x402` v2 `PaymentRequired` extension:** `PaymentRequired.extensions["delivery-receipt"].attestation` (base64url token string or parsed `paxiom.attestation.v0` JSON object).
2. **RFC 9110 / Machine Payments Protocol (`MPP`) challenge parameter:**
   ```http
   WWW-Authenticate: Payment id="chal_01", method="tempo", request="eyJ...", paxiom_attestation="eyJhdHRlc3RhdGlvblZlcnNpb24iOiJwYXhpb20uYXR0ZXN0YXRpb24udjAi..."
   ```
3. **Standalone HTTP header (on `402` challenges or `2xx` responses):**
   ```http
   X-Paxiom-Attestation: eyJhdHRlc3RhdGlvblZlcnNpb24iOiJwYXhpb20uYXR0ZXN0YXRpb24udjAi...
   ```
4. **Model Context Protocol (`MCP`) `tools/list` tool metadata (`_meta.paxiom.attestation`):**
   ```json
   {
     "name": "premium_forecast",
     "description": "Paid weather forecast endpoint",
     "inputSchema": { "type": "object" },
     "_meta": {
       "paxiom": {
         "attestation": "eyJhdHRlc3RhdGlvblZlcnNpb24iOiJwYXhpb20uYXR0ZXN0YXRpb24udjAi..."
       }
     }
   }
   ```

#### Envelope Schema & Opaque Authority-Attested Summary Signals

A `paxiom.attestation.v0` envelope contains three top-level properties (`additionalProperties: false`): `attestationVersion` (`"paxiom.attestation.v0"`), `payload`, and `signature` (`{ algorithm: "ed25519", keyId, publicKey, value }`).

`payload` (`additionalProperties: false`) binds the seller's identity to opaque authority-attested summary signals:
- `attestationId`: Non-empty certificate identifier issued by the attesting authority.
- `origin`: Canonical lowercase `https://host[:port]` seller origin (no userinfo, path, query, or fragment).
- `payTo`: Seller payment recipient identifier (EVM `0x` address, Solana base58 pubkey, or CAIP-10 account ID).
- `networks`: Non-empty array of supported CAIP-2 network strings (e.g., `["eip155:8453"]`).
- `tier`: Opaque authority-attested trust tier (`"unverified" | "verified" | "bonded"`).
- `verifiedDeliveries30d` (`integer >= 0`) & `uniquePayers30d` (`integer >= 0`): Authority-attested 30-day verified delivery and unique payer counts.
- `organicScore` (`integer` in `[0, 100]`): Opaque authority-attested summary score (`0..100`).
- `fulfillmentBps` (`integer` in `[0, 10000]`): Opaque authority-attested fulfillment summary in basis points (`0..10000`).
- `bondedMaxPerCallAtomic` (`^[0-9]+$`): Authority-attested per-call bond cap in atomic units (`"0"` when unbonded).
- `issuedAt` & `expiresAt`: RFC 3339 timestamps bounding certificate validity.
- `attester` *(optional)*: `{ name, uri?, keyId }` identifying the signing authority (`attester.keyId` MUST match `signature.keyId`).

`tier`, `organicScore`, and `fulfillmentBps` are strictly **opaque authority-attested summary signals**: this specification defines only their wire bounds and deterministic offline verification so buyer policy firewalls (e.g., `requireTrustAttestationAboveAtomic`, `minSellerOrganicScore`) remain decoupled from internal authority scoring policies.

#### Client-Side Offline Verification Rules (`<0.4 ms`, Zero Network I/O)

Buyers and pre-sign policy firewalls (`verifyTrustAttestationSync` / `verifyTrustAttestation` / `verify_trust_attestation`) MUST verify `paxiom.attestation.v0` badges completely offline in `<0.4 ms` with zero network calls during the `402` flow:

1. **Bounded Decoding & Schema Conformance (`malformed_attestation`, `unsupported_attestation_version`, `attestation_schema_invalid`):** Reject tokens exceeding `16,384` characters or maximum JSON nesting depth, enforce `attestationVersion === "paxiom.attestation.v0"` and `additionalProperties: false`, require canonical `https://` `payload.origin` (loopback `http://` allowed only when `allowLoopbackHttp: true`), and enforce `payload.attester.keyId === signature.keyId` when `attester` is present.
2. **Pinned Authority Key Check (`untrusted_attester_key`):** Decode `signature.publicKey` as canonical 32-byte base64 and require exact membership in the buyer's pinned `trustedAttesterPublicKeys` set (defaulting to `PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS`). Self-signed seller tokens MUST be rejected unless explicitly pinned by the buyer.
3. **Rolling TTL & Clock-Skew Enforcement (`attestation_invalid_ttl`, `attestation_not_yet_valid`, `attestation_expired`):** Require `0 < (expiresAt - issuedAt) <= 86,400,000 ms` (hard 24-hour client ceiling; standard authority TTL is 1 hour), `issuedAt <= nowMs + maxClockSkewMs` (default `30,000 ms`), and `nowMs < expiresAt`.
4. **Origin, Recipient & Network Binding (`attestation_origin_mismatch`, `attestation_payto_mismatch`, `attestation_network_mismatch`):**
   - `origin` binding: Require `normalizeAttestationOrigin(payload.origin)` to equal `normalizeAttestationOrigin(expectedOrigin)` derived from the target request URL, preventing cross-origin badge replay.
   - `payTo` binding: Require `normalizePayToId(payload.payTo)` to equal `normalizePayToId(expectedPayTo)` from the `402` challenge quote (case-insensitive for `0x` EVM hex; case-preserved for Solana base58), preventing recipient bait-and-switch.
   - `networks` binding: When `expectedNetwork` is specified, require case-insensitive CAIP-2 membership in `payload.networks`.
5. **Canonical RFC 8032 Ed25519 Signature (`attestation_invalid_signature`):** Verify canonical 64-byte base64 `signature.value` (enforcing strict `S < L` low-order scalar and canonical Edwards curve point encodings) over the UTF-8 bytes of RFC 8785 JCS `canonicalize({ attestationVersion, payload })`.

#### Bonded Seller Tier (`tier: "bonded"`), Cryptographic Fraud Proofs & `RefundVoucherV0` Recourse

When a seller maintains active USDC bond coverage on-chain, its `paxiom.attestation.v0` badge carries `payload.tier === "bonded"` and a positive `payload.bondedMaxPerCallAtomic` integer string:

- **Offline Pre-Payment Bond Cap Check (`<0.4 ms`):** Buyer padlock policies (`requireBondedTier` / `requireBondedTierAboveAtomic`) verify offline that `payload.tier === "bonded"` and `BigInt(payload.bondedMaxPerCallAtomic) >= challengeAmountAtomic` before invoking the buyer's wallet signer (optional live coverage inspection is available via `GET /v1/bonds/status` / `getBondStatus` / `get_bond_status`).
- **Non-Repudiable Fraud Submission & `RefundVoucherV0`:** If a bonded seller subsequently delivers a payload that fails Gate 2 (`evaluateDeliveryArbiter` / `evaluate_delivery_arbiter` returning `action: "VOID"` with `fraudEvidence.nonRepudiable === true`), the buyer — automatically via `createGuardedFetch(..., { autoReportFraud })` / `create_guarded_opener(..., auto_report_fraud=...)` or directly via `submitFraudProof` / `submit_fraud_proof` (`POST /v1/reputation/fraud-proof`) — may submit the signed `paxiom.receipt.v0` receipt, observed payload, and a `0x` `buyerRecipient` address to obtain a signed EIP-712 **`RefundVoucherV0`** (`claimId`, `vaultAddress`, `chainId`, `sellerPayTo`, `originHash`, `buyerRecipient`, `refundUsdcAtomic`, `deadline`, `signature`) redeemable on-chain for USDC.
- **Public Catalog Feeds & Live Status Shields:** Routers, facilitators, and registries can consume verified and bonded seller listings in multiple ecosystem projections via `GET /v1/directory/feed?format=paxiom|x402|mcp|oasf` and render live SVG trust/bond status shields via `GET /v1/badge.svg?origin=https://seller.example`.

### 2.2 Paid `2xx` Delivery Header (`Payment-Receipt`)

When returning the paid HTTP response, the resource server signs `{ receiptVersion, payload }` with its Ed25519 key, base64url-encodes the UTF-8 JSON receipt (RFC 4648 §5, unpadded), and emits:

```http
HTTP/1.1 200 OK
Content-Type: application/json
Payment-Response: <base64 x402 SettleResponse>
Payment-Receipt: eyJyZWNlaXB0VmVyc2lvbiI6InBheGlvbS5yZWNlaXB0LnYwIiwicGF5bG9hZCI6e...
```

During transition, implementations SHOULD also emit `X-Paxiom-Receipt` with the identical value. If a response carries both `Payment-Receipt` and `X-Paxiom-Receipt` with differing values, a buyer verifier MUST reject the response (`malformed_header`) to prevent header-smuggling ambiguity.

---

## 3. Signer Key Discovery & Authorization (`/.well-known/x402-keys.json` & W3C `did:web`)

A valid Ed25519 signature over an embedded `signature.publicKey` proves integrity, **not** signer authorization. To prevent an untrusted party from minting receipts with an arbitrary keypair, resource servers SHOULD publish their active Ed25519 public keys over HTTPS at either `/.well-known/x402-keys.json` **or** a W3C `did:web` DID document at `/.well-known/did.json` (`JsonWebKey2020` `OKP` `Ed25519`, matching `coinbase/x402` `extension-offer-and-receipt.md` §4.5.1; fallback: `/.well-known/paxiom-keys.json`):

```json
{
  "version": "x402-keys.v1",
  "issuer": "https://seller.example",
  "payTo": "0xSellerRecipientAddress...",
  "keys": [
    {
      "keyId": "seller-key-01",
      "algorithm": "ed25519",
      "publicKey": "base64-32-byte-ed25519-pubkey=="
    }
  ]
}
```

Both `discoverIssuerKeys` (`@paxiom/receipts`) and `discover_issuer_keys` (`paxiom-receipts`) also resolve W3C `did:web` documents automatically by extracting `verificationMethod[].publicKeyJwk` (`kty: "OKP"`, `crv: "Ed25519"`, RFC 8037 base64url `x`) and normalizing the 32-byte key for deterministic offline verification.

Buyers and routers verify signer authorization via two orthogonal checks:
1. **Origin Key Pinning (`expectedIssuerPublicKeys`):** Fetch `https://<seller-origin>/.well-known/x402-keys.json` (with redirect blocking and size caps) and require `signature.publicKey` to match an active `ed25519` entry.
2. **Quote Recipient Binding (`expectedPayTo`):** Require `payload.payment.payTo` (or `payload.issuer.payTo`) to match the `payTo` address the buyer actually authorized in `PaymentRequirements` (case-insensitive for `0x` EVM hex; exact case-preserved match for Solana base58).

If the signature is valid but either authorization check fails, the verifier MUST return `trustState = "unauthorized_issuer"` (`valid: false`).

---

## 4. Canonicalization & Output Binding (`jcs-sha256` and `raw-sha256`)

### 4.1 Envelope Signing Input

The Ed25519 signature (`signature.value`, canonical 64-byte base64 with `S < L` low-order scalar enforcement per RFC 8032) is computed over the UTF-8 bytes of the deterministic RFC 8785 JCS canonical serialization of:

```json
{
  "payload": { "...": "..." },
  "receiptVersion": "paxiom.receipt.v0"
}
```

### 4.2 Dual Payload Hashing Modes (`delivery.canonicalization`)

| Mode | Target `Content-Type` | `delivery.outputHash` Preimage |
|------|-----------------------|--------------------------------|
| `jcs-sha256` *(default)* | `application/json`, `application/*+json` | `sha256( utf8( canonicalize(parsedJson) ) )` |
| `raw-sha256` | `text/markdown`, `text/plain`, `text/csv`, `image/*`, `application/pdf`, `application/octet-stream` | `sha256( exactDeliveredBodyBytes )` |

All digests are formatted as `0x` + 64 lowercase hex characters (`^0x[0-9a-f]{64}$`). `delivery.statusCode` (`100..599`) optionally binds the exact HTTP status code alongside `delivery.mimeType` and `delivery.outputHash`.

---

## 5. Multi-Chain & `x402` v2 Header Binding

`payload.payment` is chain-agnostic:
- `network`: CAIP-2 string (`eip155:8453`, `eip155:84532`, `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`, etc.).
- `payer` / `payTo`: Optional string identifiers supporting EVM `0x` addresses, Solana base58 pubkeys, or CAIP-10 account IDs.
- `settlement.transactionHash`: Nullable transaction identifier supporting both EVM 32-byte tx hashes (`^0x[0-9a-f]{64}$`, normalized lowercase) and Solana 64-byte Ed25519 transaction signatures (`^[1-9A-HJ-NP-Za-km-z]{64,88}$`, case-preserved).
- `paymentRequirementsHash`: `sha256( canonicalize(PaymentRequirements) )` decoded from `PAYMENT-REQUIRED` or `PAYMENT-SIGNATURE.accepted`.
- `paymentPayloadHash`: `sha256( canonicalize(PaymentPayload) )` decoded from `PAYMENT-SIGNATURE` (fallback `X-PAYMENT`).

---

## 6. Deterministic Non-Boolean Trust States

Offline verification MUST NOT collapse unverified on-chain claims into `valid: true`. Verifiers evaluate checks in strict precedence order and return `valid: trustState === "verified"`:

| Precedence | `trustState` | Meaning |
|------------|--------------|---------|
| 1 | `unsupported_format` | Unrecognized `receiptVersion`. |
| 2 | `schema_invalid` | Envelope violates JSON Schema (`additionalProperties: false`, strict bounds). |
| 3 | `invalid_signature` | Ed25519 signature invalid, malleable (`S >= L`), or `issuer.keyId != signature.keyId`. |
| 4 | `unauthorized_issuer` | Valid signature, but `signature.publicKey` or `payTo` does not match pinned seller expectations. |
| 5 | `expired` | `payload.expiresAt` is in the past. |
| 6–7 | `request_binding_missing` / `payment_binding_missing` | Missing request or payment digest bindings. |
| 8 | `output_hash_mismatch` | Delivered payload digest does not match `delivery.outputHash`. |
| 9 | `settlement_failed` | `settlement.status === "failed"`. |
| 10 | `proof_invalid` / `proof_unavailable` | Attached execution evidence failed or could not be retrieved. |
| 11 | `settlement_claimed_not_checked` | Signature and output hash pass, **but** the receipt claims an on-chain settlement (`claimed_not_checked`, non-null `transactionHash` under `verify_only`, or `verified_settled` without a signature from a key in `trustedVerifierPublicKeys`). |
| 12 | `valid_signature_only` | Signature valid, but caller did not supply `output` or `settlement.status === "unknown"`. |
| 13 | `verified` | Schema, signature, optional signer authorization, output hash binding, and settlement rules all pass. |

When an independent verifier confirms the on-chain transfer log (e.g., via JSON-RPC receipt & ERC-20 `Transfer` / SPL Token inspection), it counter-signs a receipt setting `settlement.status = "verified_settled"` and `settlement.checkedByVerifier = true` (with its public key published at `/.well-known/x402-keys.json`).

---

## 7. Composition & Interoperability with `offer-receipt` (`v0.6`) and `settlement-attestation-receipt`

`delivery-receipt` is designed to compose directly with upstream `coinbase/x402` extension drafts rather than duplicate them:

1. **Relationship to `extension-offer-and-receipt.md` (`v0.6`):**
   - `offer-receipt` binds pre-payment commercial terms (`Offer`) and post-settlement payment acknowledgment (`Receipt: { version, network, resourceUrl, payer, issuedAt, transaction }`). It intentionally omits request-input and response-output digests for privacy-minimal review attestations.
   - `delivery-receipt` shares W3C `did:web` (`/.well-known/did.json` `JsonWebKey2020` `Ed25519`) signer discovery with `offer-receipt` §4.5.1 while adding the 4-way execution commitment (`request` + `payment` + `settlement` + `delivery.outputHash`) needed for machine-verifiable payload delivery.
2. **HTTP Middleware Ordering (`PAYMENT-RESPONSE` vs. Post-Handler `Payment-Receipt`):**
   - In standard `x402` HTTP middlewares (`@x402/express`, `@x402/fetch`, FastAPI ASGI), `PAYMENT-RESPONSE` (`SettlementResponse`) is constructed at payment-settlement time *before* the route handler finishes serializing the `2xx` HTTP response body. Carrying `outputHash` inside `PAYMENT-RESPONSE` requires delaying settlement or rewriting facilitator headers post-handler.
   - Emitting a dedicated post-handler `Payment-Receipt` HTTP header allows non-invasive response-wrapping middleware (`withPaxiomReceipt`, `createReceiptMiddleware`, `PaxiomReceiptMiddleware`) to hash the exact `2xx` body without altering facilitator settlement plumbing.
3. **Request-Input Binding (`request.requestHash` / `bodyHash`):**
   - Binding only `(resourceUrl, outputHash)` leaves parameterized `POST` endpoints (e.g., `POST /v1/infer`) open to cross-prompt cache substitution where a server returns a valid `outputHash` computed over a cheaper or cached prompt's output. `payload.request` commits to method, canonical URL, and request body hash.
4. **Explicit Preimage Disambiguation (`jcs-sha256` vs. `raw-sha256`):**
   - SDK callers and MCP tools typically inspect parsed JSON (`res.json()`), where wire whitespace has already been discarded, whereas binary/Markdown/streaming consumers — or JSON payloads containing integers outside IEEE-754 `2^53 - 1` — require exact wire-byte hashing. Explicit `delivery.canonicalization` (`"jcs-sha256" | "raw-sha256"`) prevents silent cross-implementation hash forks.
5. **Cross-SDK Reproducible Test Vector (`examples/valid.receipt.json` + `examples/valid.output.json`):**
   - Input JSON (`examples/valid.output.json`): `{"demo":true,"message":"Paxiom receipt demo output. This is the bytes the payment bought.","service":"Paxiom Receipt Demo","value":"42"}`
   - `jcs-sha256` digest: `0x36b33b7db29c8eacf3acc6bbff312ebbeabbaf53b70b956b5fc02d2c1281baf6`
   - Ed25519 public key (`paxiom-demo-key-001`): `cZASqM+TIUtIt4+ejhPvIOYxOeDBX/ofbG86H/NNLpQ=`
   - Ed25519 signature over RFC 8785 JCS `{ payload, receiptVersion }`: `P/1YDKMwtFmODNZ8p449sdpRdOJILW2Yc07lSInDu8+jMWdsdS8c+om/RTQnXvy0t9tdHmGcqimX/Wu4Nan9Cw==`

---

## 8. Reference Implementations & Conformance Vectors

- **JSON Schemas:** [`paxiom.receipt.v0.schema.json`](./paxiom.receipt.v0.schema.json) & [`paxiom.attestation.v0.schema.json`](./paxiom.attestation.v0.schema.json)
- **Canonicalization Rules:** [`canonicalization.md`](./canonicalization.md)
- **Trust State Precedence:** [`trust-states.md`](./trust-states.md)
- **Reproducible Cryptographic Fixtures:** [`examples/`](./examples/) (`valid.receipt.json`, `valid.output.json`, `output-mismatch.output.json`, `settlement-claimed-not-checked.receipt.json`, `valid.attestation.json`)
- **TypeScript / Node.js / Fetch / Express / Cloudflare Workers SDK (zero dependencies, MIT):** `@paxiom/receipts` (`0.10.0`, `standards/receipts/v0/src/`)
- **Python 3.10+ / FastAPI / ASGI SDK (zero dependencies, MIT):** `paxiom-receipts` (`0.10.0`, `standards/receipts/v0/python/`)
- **Live Free Public Reference Verifier, Bond & Reputation Directory & `did:web` Endpoint:** `https://api.paxiom.org` (`GET /.well-known/did.json`, `GET /.well-known/x402-keys.json`, `GET /v1/reputation`, `GET /v1/bonds/status`, `GET /v1/directory/feed`, `GET /v1/badge.svg`)
