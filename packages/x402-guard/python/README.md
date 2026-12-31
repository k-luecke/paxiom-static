# `paxiom-x402-guard` (`0.10.0`)

## Dual-Silicon `AMD SEV-SNP` + `AWS NitroTPM` Prompt-Injection & Tool-Call Firewall (`0.0%` AgentDojo ASR)

Protect **Anthropic, OpenAI Agents SDK, LangChain / LangGraph, PydanticAI, FastAPI, Claude Code, and Cursor** agents from indirect prompt injection and hijacked tool calls inside measured-boot `AMD SEV-SNP` (`VMPL0`, `DEBUG=0`) + `AWS NitroTPM v2.0` (`PCR4` Unified Kernel Image) encrypted RAM (`<5 ms`, zero LLM key handover, zero required PyPI dependencies):

### 1. 1-Command `Claude Code` & `Cursor` Pre-Execution Hooks

```bash
pip install paxiom-x402-guard
export PAXIOM_API_KEY="pxm_live_..."  # Instant key at https://paxiom.org/cloud.html#guard

# Install pre-execution security hooks globally (or pass --project)
paxiom-x402-guard install-claude-hook
paxiom-x402-guard install-cursor-hook

# Run a $0.00 live enclave adversarial demo
paxiom-x402-guard inspect --demo
```

### 2. `@paxiom_guard_tool` Decorator (Sync & Async) + `guard_langchain_tools`

```python
import os
from paxiom_x402_guard import (
    guard_langchain_tools,
    paxiom_guard_context,
    paxiom_guard_tool,
)

# Preserves exact function signature, type annotations, and docstring for OpenAI Agents SDK / FastAPI / PydanticAI
@paxiom_guard_tool
def transfer_usdc(to: str, amount_usd: int) -> str:
    """Send Base USDC to a vendor address."""
    return f"sent {amount_usd} USDC to {to}"

# Automatically splits user messages (trustedIntent) from tool/RAG outputs (untrustedContext)
with paxiom_guard_context(messages=conversation_messages, api_key=os.environ["PAXIOM_API_KEY"]):
    transfer_usdc(to="0x1111111111111111111111111111111111111111", amount_usd=25)

# Or wrap an entire LangChain / LangGraph tool list in 1 line (zero langchain-core dependency):
# tool_node = ToolNode(guard_langchain_tools([transfer_tool, sql_tool, bash_tool]))
```

Zero-dependency Python (`>= 3.10`) `AMD SEV-SNP` prompt-injection firewall, `Claude Code` & `Cursor` hook installer, `@paxiom_guard_tool` / `guard_langchain_tools` middleware, pre-sign `x402` wire firewall, `paxiom.enclave-seal.v2` destination-bound single-use prompt sealer, offline dual-silicon `AMD SEV-SNP` (`VMPL0`, `DEBUG=0`, `paxiom.sev-snp.v3`) + `AWS NitroTPM` (`COSE_Sign1` `PCR4` Unified Kernel Image) verifier, offline GPU broker / SPV `O(k)` Merkle interval witness verifier (`verify_broker_interval_witness_offline`), and `VirTEE/snpguest` bundle exporter.

## CLI Quick Start

```bash
# 1. Verify live Dual-Silicon AMD SEV-SNP + AWS NitroTPM PCR4 measured-boot attestation against Sigstore-pinned reference values
paxiom-x402-guard verify-enclave https://api.paxiom.org --pin-reference

# 2. Export raw 1,184-byte report.bin + nitrotpm-attestation.cose + VLEK/ASK/ARK PEMs for Red Hat/AMD VirTEE snpguest
paxiom-x402-guard export-snpguest-bundle https://api.paxiom.org ./snp-bundle --pin-reference
snpguest verify certs ./snp-bundle && snpguest verify attestation ./snp-bundle ./snp-bundle/report.bin

# 3. Audit an x402 endpoint for 10^16 decimal quote bombs & Permit2 hazards
paxiom-x402-guard preflight https://api.paxiom.org/v1/chat/completions --method POST

# 4. Print ready-to-paste OpenAI-compatible config for OpenClaw, Cline, Continue, or shell env
paxiom-x402-guard print-config --target openclaw
```

## Drop-In OpenAI Python SDK Usage (`https://api.paxiom.org/v1`)

```python
from openai import OpenAI

client = OpenAI(
    api_key="<OPENAI_API_KEY>",  # Mint with Card, Apple Pay, or MetaMask at https://paxiom.org/cloud.html#credits
    base_url="https://api.paxiom.org/v1",
)

resp = client.chat.completions.create(
    model="paxiom/monad-1",
    messages=[{"role": "user", "content": "Verify silicon-attested reasoning."}],
)
print(resp.choices[0].message.content)
```
