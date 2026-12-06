# Circle Developer Grants Application — Paxiom (`paxiom.receipt.v0` on Arc & USDC `x402`)

> **Program:** Circle Developer Grants (Arc & Circle Developer Platform — Tiered Non-Dilutive USDC)  
> **Strategic Focus Area:** Agentic Economic Activity (Autonomous AI Agents, `x402`, Policy-Controlled USDC Wallets & Verifiable Settlement)  
> **Proposed Grant Size:** `\$25,000 USDC` across 3 verifiable engineering & adoption milestones  
> **Current Baseline:** `v0.5.0` already live in production (`npm`, `PyPI`, Official MCP Registry, `https://paxiom.org`, `https://api.paxiom.org`) with Circle **Arc (`eip155:5042` / `eip155:5042002`)** & **EIP-3009 USDC** primitives already shipped in open-source MIT code.

---

## 1. Executive Summary
Autonomous AI agents are rapidly adopting **USDC** and **`x402`** to pay for APIs, data feeds, compute, and financial execution per HTTP call. However, two structural security gaps block enterprise and institutional USDC agent deployments today:
1. **Pre-Payment Phishing & Spend Drain (Before Signing EIP-3009 / Nanopayments):** Malicious or misconfigured `402 Payment Required` endpoints can advertise spoofed non-Circle ERC-20 contracts, mutate `payTo` recipients across redirects, or drain agent budgets in retry loops.
2. **Post-Settlement Delivery Repudiation (After TLS Terminates):** An on-chain USDC `Transfer` event proves funds moved, while `HTTP 200` delivers bytes over TLS. Once TLS terminates, nothing cryptographically binds the USDC payment on **Arc** or **Base** to the exact HTTP request and response payload delivered — leaving CFOs, compliance officers, and escrow arbiters unable to audit what an agent actually bought.

**Paxiom (`paxiom.receipt.v0`)** solves both halves in a zero-dependency, MIT-licensed standard and commercial compliance suite:
- **Already Shipped (`v0.5.0`):** Node/TypeScript/Cloudflare Workers (`@paxiom/receipts`, `1,792` 30-day npm downloads) and Python (`paxiom-receipts`) SDKs supporting **Circle Arc Mainnet (`eip155:5042`) & Arc Testnet (`eip155:5042002`)**, canonical Circle USDC contract pinning (`CANONICAL_USDC_BY_NETWORK`), **EIP-3009 `authorizationState` storage-slot MPT proof verification** (`computeEip3009AuthStateSlot` + `verifyEip1186Proof`), EVM receipt-trie proofs (`evm_receipt_trie_v0`), two-gate buyer spend firewalls (`@paxiom/receipts/guard`), and a live MCP/HTTP verifier (`https://api.paxiom.org` — `70` MCP tool executions, `35` offline verifications, `19` live `x402` preflight scans, `1,049` OpenAPI reads, and `10,193` MCP JSON-RPC registry probes).
- **What This Grant Unlocks on Arc & Circle Developer Platform:** First-class **live Arc BFT-finalized (`bft-finalized`) settlement counter-attestation**, **Circle Programmable Wallets + Nanopayments / Gateway receipt & spend-policy adapters**, and **CCTP v2 cross-chain USDC receipt settlement verification** across Arc, Base, Arbitrum, and Optimism.

---

## 2. Platform Alignment: How Arc & Circle Products Power Paxiom
1. **Arc (`eip155:5042` / `eip155:5042002`) as Deterministic Settlement & Attestation Layer:**
   - Unlike optimistic rollups where L2 sequencer receipts wait days for L1 finality, **Arc's deterministic BFT finality** maps directly to Paxiom's highest trust tier (`finalityTier: "bft-finalized"` in `paxiom.root.v0`, already implemented in `standards/receipts/v0/src/proofs.mjs`!).
   - With USDC as native gas and sub-second deterministic finality on Arc, agents can settle `x402` and Nanopayment calls and immediately attach an offline-verifiable `evm_receipt_trie_v0` proof anchored to an Arc `bft-finalized` block root.
2. **Circle USDC & EIP-3009 (`TransferWithAuthorization`):**
   - Paxiom's pre-payment scanner (`/v1/x402/preflight`) and buyer firewall (`evaluatePreSignPolicy`) explicitly enforce Circle's official USDC contract addresses and EIP-712 domain parameters (`name: "USD Coin", version: "2"`), blocking counterfeit ERC-20 challenges before an agent signs EIP-3009 authorizations.
   - `@paxiom/receipts/proofs` includes `computeEip3009AuthStateSlot(authorizer, nonce)` to verify EIP-3009 nonce consumption directly against `eth_getProof` storage tries without trusting an intermediary RPC's boolean response.
3. **Circle Programmable Wallets, Nanopayments & CCTP:**
   - Our grant roadmap wires Paxiom's `SpendLedger` + `evaluatePreSignPolicy` directly around Circle Programmable Wallets for policy-controlled autonomous agent treasuries, and extends `paxiom.receipt.v0` settlement proofs to verify Circle Nanopayments batch settlements and CCTP burn-and-mint attestations.

---

## 3. Proven Shipping Track Record & Live Traction
- **Entity & Lead:** Driftbound Labs LLC — Kyle W. Luecke (Systems & Cryptography Engineer).
- **100% Shipped Code (Zero Slideware):**
  - **Specification & Dual Zero-Dep SDKs (`v0.5.0`):** `https://paxiom.org` · `https://github.com/k-luecke/paxiom-static` · npm `@paxiom/receipts` · PyPI `paxiom-receipts`.
  - **Airgapped WebCrypto Browser Verifier:** `https://paxiom.org/verify.html` (strict `connect-src 'none'` CSP verifying Ed25519 signatures and EVM MPT proofs entirely in-browser).
  - **Live Verifier & Official MCP Registry Server (`io.github.k-luecke/paxiom-receipts`):** `https://api.paxiom.org` (`1,792` 30-day npm downloads; `70` MCP tool executions, `35` HTTP offline verifications, and `19` live `x402` preflight scans separated transparently from `1,049` OpenAPI reads and `10,193` MCP JSON-RPC registry probes on `GET /stats`).
  - **Ecosystem Adoption:** Upstream PRs open in `coinbase/agentkit#1660` and `x402-foundation/x402#4289`, merged in `punkpeye/awesome-remote-mcp-servers#4800`, plus 6 open integration PRs across live `x402` APIs and MCP wallets.
- **Commercial Sustainability:** Monetized via **Paxiom Cloud Audit Vault** (`\$49–\$199/mo` Stripe SaaS compliance log & automated settlement counter-attestation for B2B agent teams) and **Paxiom Signed EVM Pre-Flight** (`\$29–\$79/mo`), ensuring long-term self-sustaining maintenance after the grant period.

---

## 4. Proposed Milestones & Budget (`\$25,000 USDC` Total)

### Milestone 1 — Live Arc (`eip155:5042002` / `eip155:5042`) RPC Settlement Verifier, Preflight Scanner & `bft-finalized` Root Witness (`\$7,500 USDC` · Weeks 1–3)
- **Deliverables:**
  1. Extend `runtime/receipt-verifier/onchain-settlement.mjs` and `x402-preflight.mjs` on `https://api.paxiom.org` with live **Arc Testnet (`eip155:5042002`)** and **Arc Mainnet (`eip155:5042`)** RPC verification, canonical USDC gas/token validation, and `bft-finalized` `evm_receipt_trie_v0` proof construction.
  2. Deploy `PaxiomRootRegistry.sol` on Arc and run an automated `paxiom.root.v0` (`finalityTier: "bft-finalized"`) block-root witness endpoint.
  3. Ship deterministic Arc conformance fixtures (`arc-usdc-receipt-proof.json`) across Node, WebCrypto, and Python test suites.
- **Acceptance Criteria:** Public live smoke test on `https://api.paxiom.org/v1/receipt/verify-live` upgrading an Arc USDC transaction from `claimed_not_checked` to `verified` with an offline-verifiable `bft-finalized` MPT proof.

### Milestone 2 — Circle Programmable Wallets & Nanopayments Guard Adapter (`\$10,000 USDC` · Weeks 4–7)
- **Deliverables:**
  1. Ship `@paxiom/receipts/circle` (Node/TS/Workers) and `paxiom_receipts.circle` (Python) drop-in adapters wrapping **Circle Programmable Wallets** (Developer-Controlled & User-Controlled agent wallets) with Paxiom's Gate 1 `evaluatePreSignPolicy` (per-call/rolling USDC caps, `payTo` origin pinning, counterfeit asset blocking) and Gate 2 `evaluateDeliveryArbiter`.
  2. Add first-class `circle-nanopayments` payment scheme verification to `paxiom.receipt.v0` so high-frequency micro-batched USDC API calls carry cryptographic per-response delivery receipts without per-call L1 gas overhead.
  3. Publish an end-to-end runnable reference template ("Autonomous Treasury-Guarded AI Agent on Arc + Circle Programmable Wallets + Paxiom Cloud Audit Vault").
- **Acceptance Criteria:** Published `v0.6.0` npm + PyPI release, `100%` passing CI test vectors, and public developer tutorial + video walkthrough.

### Milestone 3 — CCTP v2 Cross-Chain USDC Receipt Verification & Ecosystem Onboarding (`\$7,500 USDC` · Weeks 8–10)
- **Deliverables:**
  1. Add **Circle CCTP v2** cross-domain message & attestation verification (`cctp_v2_attestation_v0`) to `@paxiom/receipts/proofs`, allowing an agent paying USDC from Base/Arbitrum into an Arc-settled API (or vice versa via Circle Gateway/CCTP) to verify the complete chain `(HTTP Request, Source Burn Tx, Circle Iris Attestation, Arc Mint/Settlement, Delivered Output SHA-256)` offline.
  2. Onboard at least **5 live `x402` / MCP tool providers** onto Arc + `Payment-Receipt` headers and publish an open Circle/Arc Agentic Commerce Conformance Report.
- **Acceptance Criteria:** Live CCTP v2 cross-chain receipt verification in `verify.html` + `api.paxiom.org`, 5 live integrated endpoints, and published conformance report.
