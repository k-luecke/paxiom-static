# Base Builder Grants Application — Paxiom (`@paxiom/receipts` v0.5.0)

> **Portal:** Base Builder Grants (Cohort / Rolling Submission — Up to \$5,000 + Builder Stack Credits + Base GTM)  
> **Primary Track:** AI Agents for Commerce, `x402` Protocol Implementations & Autonomous Trading  
> **Status:** 100% Shipped on Base Mainnet (`eip155:8453`) · Ready to Paste & Submit

---

## 1. Contact & Entity Details
- **Applicant / Lead Engineer:** Kyle W. Luecke (Founder, Driftbound Labs LLC)
- **Email:** `kyle@paxiom.org`
- **Website:** `https://paxiom.org`
- **Live Verifier & MCP Runtime:** `https://api.paxiom.org`
- **GitHub:** `https://github.com/k-luecke/paxiom-static`
- **X / Telegram:** *(fill in handle before submitting)*

---

## 2. Project Identity & One-Line Description
- **Project Name:** Paxiom (`paxiom.receipt.v0`)
- **One-Line Description (138 chars):**
  > Open Ed25519 delivery receipts, pre-sign spend firewalls, and offline Base MPT settlement proofs for `x402` APIs and autonomous agents.

---

## 3. Team Background
Kyle Luecke is the founder and systems engineer behind **Driftbound Labs LLC**, building zero-dependency cryptographic verification infrastructure, EVM execution simulators (`revm`), and high-reliability protocol tooling on Base. Over the past two quarters, Kyle designed, audited (closing 181 security & conformance findings across four repos), and shipped the `paxiom.receipt.v0` (`v0.5.0`) specification, zero-dependency TypeScript/WebCrypto (`@paxiom/receipts`) and Python (`paxiom-receipts`) SDKs, an airgapped browser receipt inspector, an Official MCP Registry server, a live Base Mainnet `IntentAndHookSolver` (`ExecutorV3`), and upstream security/receipt PRs to `coinbase/agentkit` (`#1660`) and `x402-foundation/x402` (`#4289`).

---

## 4. Direct Product Links
- **Product & Specification Site:** `https://paxiom.org`
- **Airgapped Local Browser Inspector:** `https://paxiom.org/verify.html`
- **Live Base Mainnet Verifier & Remote MCP Server:** `https://api.paxiom.org` (`https://api.paxiom.org/version`, `https://api.paxiom.org/stats`)
- **Cloud Audit Vault & Signed Base Pre-Flight API:** `https://paxiom.org/cloud.html`
- **npm Package (`v0.5.0`, zero deps):** `https://www.npmjs.com/package/@paxiom/receipts`
- **PyPI Package (`v0.5.0`, zero deps):** `https://pypi.org/project/paxiom-receipts/`
- **Official MCP Registry:** `io.github.k-luecke/paxiom-receipts`
- **Upstream Coinbase AgentKit PR:** `https://github.com/coinbase/agentkit/pull/1660`
- **Upstream `x402` Foundation Docs PR:** `https://github.com/x402-foundation/x402/pull/4289`

---

## 5. 90-Second Loom Walkthrough Script (`demo-base-grant.mjs`)
Run locally before recording:
```bash
cd /home/kyle_w_luecke/paxiom2.0/paxiom-static
node docs/base-grant/demo-base-grant.mjs bc_YOUR_BASE_BUILDER_CODE
```
- **0:00–0:20 (The Problem on Base `x402`):** When an AI agent pays Base USDC via `x402`, an ERC-20 `Transfer` log proves funds moved, while `HTTP 200` delivers bytes over TLS. Once TLS terminates, nothing proves what payload the agent actually received — and before signing EIP-3009, agents face spoofed ERC-20 token challenges and `payTo` bait-and-switch traps.
- **0:20–0:50 (Live Terminal — Gate 1 Firewall + `ERC-8021` Builder Code):** Run `node docs/base-grant/demo-base-grant.mjs`. Show Gate 1 (`evaluatePreSignPolicy`) deterministically blocking a spoofed ERC-20 token on Base before the wallet signs, approving canonical Base USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`), and appending/decoding an **ERC-8021 Schema 2 Base Builder Code** calldata suffix (`0x8021...8021`).
- **0:50–1:30 (Offline Base OP-Stack MPT Proof + Airgapped Inspector):** Show `verifyReceipt` verifying a real Base Mainnet (`0x7e`/`0x02` OP-Stack) receipt-trie Merkle-Patricia Trie proof against the canonical block `receiptsRoot` in `< 2 ms` with **0 RPC calls**, followed by Gate 2 (`evaluateDeliveryArbiter`) releasing escrow (`CAPTURE`). Flash `https://paxiom.org/verify.html` (`CSP: connect-src 'none'`) and `https://api.paxiom.org/stats` (`10,000+` live MCP JSON-RPC calls).

---

## 6. Base Mainnet Smart Contracts & On-Chain Artifacts
1. **Live Deployed Base Mainnet Execution / Pre-Flight Contract (`eip155:8453`):**
   - `IntentAndHookSolver` (`ExecutorV3`): `0x1c98b5991ef89c2bd1415080dee763404a3e7623`
2. **Base Root Anchor Contract (`PaxiomRootRegistry.sol` in `docs/base-grant/PaxiomRootRegistry.sol`):**
   - Immutable, ownerless/adminless Base Mainnet block-root registry (`anchorBlockRoots`) with native **ERC-8021** trailing Builder Code calldata compatibility.
   - *(Optional 1-command Base Mainnet deploy before form submission — costs `< \$0.01` Base gas; replace address in form once deployed):*
     ```bash
     forge create docs/base-grant/PaxiomRootRegistry.sol:PaxiomRootRegistry \
       --rpc-url https://mainnet.base.org \
       --constructor-args <YOUR_ATTESTER_ADDRESS> \
       --Interactive
     ```
3. **Canonical Base USDC Pinning (`eip155:8453`):**
   - `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (enforced in `@paxiom/receipts/guard`, `@paxiom/receipts/proofs`, and `https://api.paxiom.org/v1/x402/preflight`).

---

## 7. Track Selection
**AI Agents for Commerce, `x402` Protocol Implementations, and Autonomous Trading**

---

## 8. Traction & Usage Metrics (Strictly Separated Public Telemetry)
- **Package Downloads (`https://api.npmjs.org/downloads/point/last-month/@paxiom/receipts`):**
  - **`1,792` npm downloads in the last 30 days** (`108` in the most recent 7-day window) for `@paxiom/receipts`.
- **Live Public Reference Runtime (`https://api.paxiom.org/stats` — zero-PII public counters, explicitly separating tool calls from registry probes):**
  - **Direct Tool & Verification Executions:** `70` MCP tool executions (`verify_receipt: 20`, `explain_receipt: 19`, `get_x402_verifier_info: 31`), `35` HTTP offline receipt verifications (`/v1/receipt/verify`), `19` live SSRF-hardened Base `x402` preflight scans (`/v1/x402/preflight`), and `48` demo fixture reads.
  - **Automated Discovery & Registry Probes:** `1,049` OpenAPI 3.1 specification reads, `230` root service-index reads, `59` `llms.txt` reads, and `10,193` MCP JSON-RPC protocol/registry health calls since the `2026-11-24` deploy.
- **Shipped Multi-Language Zero-Dependency Packages (`v0.5.0`, MIT):**
  - `@paxiom/receipts` on npm (ESM + CommonJS + Cloudflare Workers WebCrypto + TypeScript `nodenext` declarations, matching `@coinbase/agentkit` build requirements, with dual `x402` + `MPP` support).
  - `paxiom-receipts` on PyPI (pure Python 3.10+ stdlib Ed25519 + FastAPI/ASGI middleware + buyer policy guard + MPT proof verifier + `paxiom_cloud` compliance sink).
  - Listed on the **Official MCP Registry** (`io.github.k-luecke/paxiom-receipts`), `mcpservers.org`, and merged into **`punkpeye/awesome-remote-mcp-servers` (`#4800`)**.
- **Active Ecosystem & Coinbase Upstream Integrations:**
  - Open upstream PR in **Coinbase AgentKit** (`coinbase/agentkit#1660` — pre-sign `x402` spend policy guardrails + offline `Payment-Receipt` verification across TypeScript & Python).
  - Open upstream PR in **`x402` Foundation** (`x402-foundation/x402#4289` — third-party utilities directory).
  - 6 active partner integration PRs open across live Base `x402` sellers, ZK provers, and MCP buyer wallets (`toolsnap-mcp#156`, `proofport-ai#43`, `gatefareio/mcp-server#8`, `anchor-x402#6`, `x402-seller#8`, `x402-wallet-for-claude-desktop#3`).

---

## 9. Monetization Model (How Paxiom Generates Revenue Today)
We keep the `paxiom.receipt.v0` standard, SDKs, and public reference verifier **100% MIT-free** so Base `x402` adoption faces zero friction or per-call tax, and monetize via two live **Stripe B2B SaaS** products operated by Driftbound Labs LLC (`https://paxiom.org/cloud.html`):
1. **Paxiom Cloud Audit Vault (`\$49/mo` Starter · `\$199/mo` Pro):** One-line SDK hook (`onReceipt: paxiomCloud({ apiKey })`) that streams every issued/verified receipt and `@paxiom/receipts/guard` firewall alert (`VOID`, `HOLD_FOR_DISPUTE`, spoofed-token block) into a tamper-evident hash-chained compliance log with automatic Base Mainnet `verified_settled` RPC counter-attestation, tamper/rug webhooks, and 1-click CSV/JSON CFO & auditor exports.
2. **Paxiom Signed EVM Pre-Flight (`\$29/mo` Builder · `\$79/mo` Pro + `\$5/\$25` Prepaid Agent Packs):** Production reference API serving deterministic Base Mainnet `Multicall3` swap & calldata revert pre-flight simulations (`POST /v1/evm/preflight`), with every response cryptographically signed with `Payment-Receipt` / `X-Paxiom-Receipt` (`paxiom.receipt.v0`).

---

## 10. Go-To-Market (GTM) Strategy (Next 3 Months)
- **Month 1 — Upstream Wallet & Facilitator Defaulting:** Land `coinbase/agentkit#1660` and `x402-foundation/x402#4289` so every AgentKit developer gets opt-in Base `x402` spend-firewall protection and `Payment-Receipt` verification out of the box; close our first 10 `x402` Bazaar seller middleware integrations (`withPaxiomReceipt` / `PaxiomReceiptMiddleware`).
- **Month 2 — Paxiom Cloud Audit Vault Self-Serve Onboarding:** Convert multi-agent and compliance-sensitive API teams from our `21+` audited `x402` Bazaar target list onto the `\$49–\$199/mo` Cloud Audit Vault using live preflight security audits (`/v1/x402/preflight`) as the technical wedge.
- **Month 3 — Automated Base `PaxiomRootRegistry` Sequencer Witness & `AuthCaptureEscrow` Arbitration:** Run a continuous ERC-8021-tagged Base Mainnet root-anchoring cadence on `PaxiomRootRegistry` so edge/browser verifiers can validate `evm_receipt_trie_v0` USDC settlement proofs completely offline against Base-anchored roots.

---

## 11. Base Builder Code (`ERC-8021` Attribution)
- **Builder Code:** *(paste your registered `bc_...` code from `base.dev`)*
- **Native SDK Integration:** `@paxiom/receipts@0.5.0` (`@paxiom/receipts/proofs` and `paxiom_receipts.proofs`) ships zero-dependency **ERC-8021 Schema 2** calldata encoders and decoders (`encodeErc8021Suffix`, `appendErc8021Suffix`, `decodeErc8021Suffix`) that tag Base `x402` settlement transactions and `PaxiomRootRegistry.anchorBlockRoots` calls with `{ appCode, walletCode, serviceCodes: ['paxiom-receipts-v0.5'] }` ending in `0x80218021802180218021802180218021`.

---

## 12. Current Bottlenecks
1. **Upstream Review Bandwidth:** Getting maintainer eyes on external security/standards PRs (`coinbase/agentkit#1660` and `x402-foundation/x402#4289`) so agent wallets verify `Payment-Receipt` headers automatically alongside seller adoption.
2. **Dedicated Base Archive & High-Throughput RPC Quota:** Scaling `POST /v1/receipt/verify-live` (which reconstructs full Base block `eth_getBlockReceipts` Modified Merkle-Patricia Tries for offline `evm_receipt_trie_v0` proofs) and `POST /v1/quant/base-preflight` beyond public RPC rate limits as MCP traffic (`10k+` JSON-RPC calls) grows.

---

## 13. Infrastructure Credit Preferences (Builder Stack)
1. **Base RPC / Node Credits** (Coinbase CDP / QuickNode / Alchemy — high-throughput `eth_getBlockReceipts` + `Multicall3` state simulation on Base Mainnet).
2. **Cloud Compute Credits** (AWS / Render / Cloudflare — hosting redundant Cloud Audit Vault & `revm` simulation workers).
3. **LLM Inference Credits** (automated Bazaar endpoint security scanning & compliance report generation).
