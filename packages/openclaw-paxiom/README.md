# `@paxiom/openclaw-paxiom`

Official OpenClaw provider plugin for **Paxiom Clearing** (`paxiom/monad-1` + `AMD SEV-SNP` hardware-attested inference).

## Highlights

- **`paxiom/monad-1` (`$0.28 / $0.85` per 1M tokens, `16,384` max output):** `88.3%` AIME 2024+2025, `87.5%` BFCL v4 tool calling, `0.0%` (`0/32`) `AgentDojo` indirect prompt-injection breach rate, and `0.313 Wh` per verified solve.
- **Zero Port `8402` Collision:** Runs its local receipt-verifying proxy on `127.0.0.1:4020` so it coexists cleanly alongside `@blockrun/clawrouter` (`localhost:8402`).
- **Three Instant Auth Rails (`openclaw auth`):**
  1. **1-Click MetaMask Credit Pack (`OPENAI_API_KEY`):** Exact emitted-token metering (`0%` unused `max_tokens` overcharge) at `https://paxiom.org/cloud.html#credits`.
  2. **Self-Custodial Base `USDC` `x402` Wallet:** Auto-generated at `~/.paxiom/agent-wallet.json` (`0600`) with local pre-signature quote-bomb protection.
  3. **GitHub Developer Trial:** One-time Sybil-gated instant start for GitHub accounts `>= 180` days old.
- **Fail-Closed Jurisdiction Pinning (`geoPolicy`):** `allied` (default OFAC-screened allied bare metal), `us-only`, `eu-gdpr`, or `allied-hardware-tee`.

## Install

```bash
openclaw plugins install @paxiom/openclaw-paxiom
```

## License

MIT


## Standalone `AMD SEV-SNP` Prompt-Injection & Tool-Call Firewall (`v0.6.0`)

Protects OpenClaw shell, browser, email, and wallet tools against indirect prompt injection inside `AMD SEV-SNP` encrypted RAM (`0.0%` ETH Zurich AgentDojo breach rate, zero LLM API key handover).

- **Try free live demo:** https://paxiom.org/cloud.html#guard or `npx -y @paxiom/x402-guard inspect --demo`
- **Production keys (`$29/mo` for `100,000` scans + 90-day Audit Vault, or `$5-$100` Card / Apple Pay / Base USDC packs):** https://paxiom.org/cloud.html#guard
